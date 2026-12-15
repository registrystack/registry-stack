// SPDX-License-Identifier: Apache-2.0
//! Offline OpenAPI 3.0 / 3.1 public contract extraction and projection.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use oxiri::{Iri, IriRef};
use registry_platform_canonical_json::parse_json_preserving_integers;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use thiserror::Error;

use crate::sha256_uri;

/// Maximum accepted byte length for one OpenAPI JSON document.
pub const MAX_OPENAPI_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of operations accepted in one public OpenAPI document.
pub const MAX_OPENAPI_OPERATIONS: usize = 256;

const MAX_REF_CHAIN_HOPS: usize = 32;

/// One extracted HTTP operation from a public OpenAPI document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedOperation {
    pub operation_id: Option<String>,
    pub method: String,
    pub path: String,
    pub summary: Option<String>,
}

/// Deterministic summary extracted from one validated public OpenAPI document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedOpenApi {
    pub openapi_digest: String,
    pub resolved_server_url: String,
    pub operations: Vec<ExtractedOperation>,
}

/// Failures never repeat values from a potentially private source OpenAPI document.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenApiError {
    #[error("Use an OpenAPI JSON file of at most 4 MiB.")]
    TooLarge,
    #[error("Supply one OpenAPI 3.0.x or 3.1.x JSON document with a paths object and no duplicate keys.")]
    InvalidDocument,
    #[error("Use document-local JSON pointers for schema references. Inline references under a schema $id and replace recursive or anchor references before publishing.")]
    UnsupportedSchemaReference,
    #[error("OpenAPI documents must be self-contained. External references are not allowed.")]
    ExternalReference,
    #[error("Define named security schemes in components.securitySchemes and resolve every local $ref inside the document without cycles or path-item indirection.")]
    UnresolvedReference,
    #[error("Map each discriminator value to a local schema name or a #/components/schemas/Name reference.")]
    InvalidMapping,
    #[error("Set an unambiguous HTTPS server URL without server variables, credentials, query, fragment, or empty path segments (HTTP is allowed only on localhost, 127.0.0.1, or [::1]).")]
    InvalidServer,
    #[error("The OpenAPI server URL does not match the expected service endpoint URL.")]
    ServerMismatch,
    #[error(
        "Use lower-case OpenAPI methods, standard path item fields, or x- extensions under paths."
    )]
    InvalidMethod,
    #[error(
        "Use distinct OpenAPI paths. Changing only a template parameter name leaves the same path."
    )]
    AmbiguousPath,
    #[error("Select 1 to 256 distinct operationId values.")]
    InvalidSelection,
    #[error(
        "Use 1 to 128 ASCII letters, digits, dots, underscores, or hyphens for each operationId."
    )]
    InvalidId,
    #[error("Use a unique operationId for each OpenAPI operation.")]
    DuplicateId,
    #[error("Check that each selected operationId occurs in a supported method under paths.")]
    UnknownId,
    #[error("Use a path of at most 2048 characters starting with / and containing only unreserved segments or distinct whole {{name}} parameters.")]
    InvalidPath,
    #[error("Omit the operation summary or supply 1 to 512 characters of public text on one line without controls.")]
    InvalidSummary,
    #[error("An OpenAPI document may describe at most 256 operations.")]
    TooManyOperations,
}

/// Validate one offline OpenAPI 3.0 or 3.1 JSON document and extract its server URL and operations.
///
/// The returned `openapi_digest` hashes the exact original input bytes.
pub fn extract_public_openapi(
    openapi_bytes: &[u8],
    contract_url: &str,
    expected_endpoint_url: Option<&str>,
) -> Result<ExtractedOpenApi, OpenApiError> {
    if openapi_bytes.len() > MAX_OPENAPI_BYTES {
        return Err(OpenApiError::TooLarge);
    }

    let document =
        parse_json_preserving_integers(openapi_bytes).map_err(|_| OpenApiError::InvalidDocument)?;
    validate_openapi_root(&document)?;
    validate_all_refs(&document)?;

    let contract_iri = parse_contract_iri(contract_url)?;
    let resolved_server_url = resolve_document_server_url(&document, &contract_iri)?;
    if let Some(expected) = expected_endpoint_url {
        if !valid_endpoint(expected) {
            return Err(OpenApiError::ServerMismatch);
        }
        if resolved_server_url.trim_end_matches('/') != expected.trim_end_matches('/') {
            return Err(OpenApiError::ServerMismatch);
        }
    }

    let paths = document
        .get("paths")
        .and_then(Value::as_object)
        .ok_or(OpenApiError::InvalidDocument)?;
    let mut seen_paths = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut operations = Vec::new();
    let mut security_schemes = BTreeSet::new();
    if let Some(security) = document.get("security") {
        collect_security_scheme_names(security, &mut security_schemes)?;
    }

    for (path, item) in paths {
        if path.starts_with("x-") {
            continue;
        }
        if !path.starts_with('/') {
            return Err(OpenApiError::InvalidDocument);
        }
        if !valid_path(path) {
            return Err(OpenApiError::InvalidPath);
        }
        let shape = path_shape(path);
        if !seen_paths.insert(shape) {
            return Err(OpenApiError::AmbiguousPath);
        }
        let item = item.as_object().ok_or(OpenApiError::InvalidDocument)?;
        check_server_override(item.get("servers"), &contract_iri, &resolved_server_url)?;

        for (method, operation) in item {
            match method.as_str() {
                "get" | "head" | "post" | "put" | "patch" | "delete" | "options" | "trace" => {}
                "parameters" | "servers" | "summary" | "description" => continue,
                "$ref" => return Err(OpenApiError::UnresolvedReference),
                key if key.starts_with("x-") => continue,
                _ => return Err(OpenApiError::InvalidMethod),
            }
            let op_map = operation.as_object().ok_or(OpenApiError::InvalidDocument)?;
            if op_map.contains_key("$ref") {
                return Err(OpenApiError::UnresolvedReference);
            }
            check_server_override(op_map.get("servers"), &contract_iri, &resolved_server_url)?;

            let operation_id = match op_map.get("operationId") {
                Some(id_value) => {
                    let id = id_value.as_str().ok_or(OpenApiError::InvalidDocument)?;
                    if !valid_operation_id(id) {
                        return Err(OpenApiError::InvalidId);
                    }
                    if !seen_ids.insert(id.to_owned()) {
                        return Err(OpenApiError::DuplicateId);
                    }
                    Some(id.to_owned())
                }
                None => None,
            };

            let summary = match op_map.get("summary") {
                Some(summary_value) => Some(validate_summary(summary_value)?),
                None => None,
            };

            operations.push(ExtractedOperation {
                operation_id,
                method: method.to_ascii_uppercase(),
                path: path.clone(),
                summary,
            });
            if operations.len() > MAX_OPENAPI_OPERATIONS {
                return Err(OpenApiError::TooManyOperations);
            }
        }
    }

    if operations.is_empty() {
        return Err(OpenApiError::InvalidDocument);
    }
    operation_security(&document, paths, &mut security_schemes)?;
    let declared_schemes = &document["components"]["securitySchemes"];
    if security_schemes
        .iter()
        .any(|name| !declared_schemes[name].is_object())
    {
        return Err(OpenApiError::UnresolvedReference);
    }

    operations.sort_by(|left, right| {
        left.method
            .cmp(&right.method)
            .then_with(|| left.path.cmp(&right.path))
    });

    Ok(ExtractedOpenApi {
        openapi_digest: sha256_uri(openapi_bytes),
        resolved_server_url,
        operations,
    })
}

/// Project a self-contained public OpenAPI JSON document containing only the named operations,
/// their transitive local `#/components/...` dependencies, and referenced security schemes,
/// with example annotations removed and literal schema values preserved.
pub fn select_public_openapi(
    openapi_bytes: &[u8],
    operation_ids: &[&str],
    server_url_override: Option<&str>,
) -> Result<Value, OpenApiError> {
    if !(1..=MAX_OPENAPI_OPERATIONS).contains(&operation_ids.len()) {
        return Err(OpenApiError::InvalidSelection);
    }
    let selected_ids: BTreeSet<&str> = operation_ids.iter().copied().collect();
    if selected_ids.len() != operation_ids.len() {
        return Err(OpenApiError::InvalidSelection);
    }
    if selected_ids.iter().any(|id| !valid_operation_id(id)) {
        return Err(OpenApiError::InvalidId);
    }
    if server_url_override.is_some_and(|server_url| {
        server_url.contains('{') || server_url.contains('}') || !valid_endpoint(server_url)
    }) {
        return Err(OpenApiError::InvalidServer);
    }
    if openapi_bytes.len() > MAX_OPENAPI_BYTES {
        return Err(OpenApiError::TooLarge);
    }

    let document =
        parse_json_preserving_integers(openapi_bytes).map_err(|_| OpenApiError::InvalidDocument)?;
    validate_openapi_root(&document)?;
    validate_all_refs(&document)?;

    let info_source = document
        .get("info")
        .and_then(Value::as_object)
        .ok_or(OpenApiError::InvalidDocument)?;
    let info_title = info_source
        .get("title")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or(OpenApiError::InvalidDocument)?;
    let info_version = info_source
        .get("version")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or(OpenApiError::InvalidDocument)?;
    let mut projected_info = Map::new();
    projected_info.insert("title".to_owned(), Value::String(info_title.to_owned()));
    projected_info.insert("version".to_owned(), Value::String(info_version.to_owned()));
    if let Some(summary) = info_source.get("summary") {
        let text = summary.as_str().ok_or(OpenApiError::InvalidDocument)?;
        projected_info.insert("summary".to_owned(), Value::String(text.to_owned()));
    }
    if let Some(description) = info_source.get("description") {
        let text = description.as_str().ok_or(OpenApiError::InvalidDocument)?;
        projected_info.insert("description".to_owned(), Value::String(text.to_owned()));
    }

    let placeholder_base =
        Iri::parse("https://openapi.invalid/openapi.json").expect("valid static base IRI");
    let source_servers = if server_url_override.is_none() {
        validate_source_servers_for_projection(document.get("servers"), &placeholder_base)?
    } else {
        None
    };

    let paths = document
        .get("paths")
        .and_then(Value::as_object)
        .ok_or(OpenApiError::InvalidDocument)?;
    let mut seen_paths = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut matched_ids = BTreeSet::new();
    let mut operation_refs = BTreeSet::new();
    let mut projected_paths = Map::new();
    let mut security_schemes = BTreeSet::new();

    for (path, item) in paths {
        if path.starts_with("x-") {
            continue;
        }
        if !path.starts_with('/') {
            return Err(OpenApiError::InvalidDocument);
        }
        if !seen_paths.insert(path_shape(path)) {
            return Err(OpenApiError::AmbiguousPath);
        }
        let item = item.as_object().ok_or(OpenApiError::InvalidDocument)?;
        let mut selected_item = Map::new();

        for (method, operation) in item {
            match method.as_str() {
                "get" | "head" | "post" | "put" | "patch" | "delete" | "options" | "trace" => {}
                "parameters" | "servers" | "summary" | "description" => continue,
                "$ref" => return Err(OpenApiError::UnresolvedReference),
                key if key.starts_with("x-") => continue,
                _ => return Err(OpenApiError::InvalidMethod),
            }
            let op_map = operation.as_object().ok_or(OpenApiError::InvalidDocument)?;
            if op_map.contains_key("$ref") {
                return Err(OpenApiError::UnresolvedReference);
            }
            let Some(id_value) = op_map.get("operationId") else {
                continue;
            };
            let id = id_value.as_str().ok_or(OpenApiError::InvalidDocument)?;
            if !valid_operation_id(id) {
                return Err(OpenApiError::InvalidId);
            }
            if !seen_ids.insert(id.to_owned()) {
                return Err(OpenApiError::DuplicateId);
            }
            if selected_ids.contains(id) {
                if !valid_path(path) {
                    return Err(OpenApiError::InvalidPath);
                }
                if let Some(summary_value) = op_map.get("summary") {
                    let _ = validate_summary(summary_value)?;
                }
                matched_ids.insert(id);
                let segment = path.replace('~', "~0").replace('/', "~1");
                operation_refs.insert(format!("#/paths/{segment}/{method}"));
                let mut cleaned = operation.clone();
                if server_url_override.is_some() {
                    if let Some(object) = cleaned.as_object_mut() {
                        object.remove("servers");
                    }
                }
                selected_item.insert(method.clone(), cleaned);
            }
        }

        if !selected_item.is_empty() {
            if server_url_override.is_none() {
                if let Some(servers) = item.get("servers") {
                    selected_item.insert("servers".to_owned(), servers.clone());
                }
            }
            if let Some(parameters) = item.get("parameters") {
                selected_item.insert("parameters".to_owned(), parameters.clone());
            }
            projected_paths.insert(path.clone(), Value::Object(selected_item));
        }
    }

    if matched_ids.len() != selected_ids.len() {
        return Err(OpenApiError::UnknownId);
    }

    let mut projected_security = None;
    if operation_security(&document, &projected_paths, &mut security_schemes)? {
        if let Some(top_security) = document.get("security") {
            collect_security_scheme_names(top_security, &mut security_schemes)?;
            projected_security = Some(top_security.clone());
        }
    }

    let projection = Projection {
        document: &document,
        ids: &selected_ids,
        operation_refs,
    };
    let mut projected_paths_value = Value::Object(projected_paths);
    projection.clean(&mut projected_paths_value, Context::Names);
    let projected_components =
        collect_reachable_components(&projection, &projected_paths_value, &security_schemes)?;

    let mut root = Map::new();
    root.insert("openapi".to_owned(), document["openapi"].clone());
    root.insert("info".to_owned(), Value::Object(projected_info));
    if let Some(dialect) = document.get("jsonSchemaDialect") {
        root.insert("jsonSchemaDialect".to_owned(), dialect.clone());
    }
    if let Some(server_url) = server_url_override {
        root.insert("servers".to_owned(), json!([{ "url": server_url }]));
    } else if let Some(servers) = source_servers {
        root.insert("servers".to_owned(), servers);
    }
    if let Some(security) = projected_security {
        root.insert("security".to_owned(), security);
    }
    root.insert("paths".to_owned(), projected_paths_value);
    if !projected_components.is_empty() {
        root.insert("components".to_owned(), Value::Object(projected_components));
    }

    let projected = Value::Object(root);
    let projected_bytes =
        serde_json::to_vec(&projected).map_err(|_| OpenApiError::InvalidDocument)?;
    let verify_contract_url = server_url_override.unwrap_or("https://openapi.invalid/openapi.json");
    extract_public_openapi(&projected_bytes, verify_contract_url, server_url_override)?;
    Ok(projected)
}

fn validate_openapi_root(document: &Value) -> Result<(), OpenApiError> {
    let Some(root) = document.as_object() else {
        return Err(OpenApiError::InvalidDocument);
    };
    let version = root
        .get("openapi")
        .and_then(Value::as_str)
        .ok_or(OpenApiError::InvalidDocument)?;
    if !version
        .strip_prefix("3.0.")
        .or_else(|| version.strip_prefix("3.1."))
        .is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(OpenApiError::InvalidDocument);
    }
    if root
        .get("jsonSchemaDialect")
        .is_some_and(|d| d.as_str().is_none_or(|s| Iri::parse(s).is_err()))
    {
        return Err(OpenApiError::InvalidDocument);
    }
    if root.get("info").is_some_and(|info| !info.is_object()) {
        return Err(OpenApiError::InvalidDocument);
    }
    if !root.get("paths").is_some_and(Value::is_object) {
        return Err(OpenApiError::InvalidDocument);
    }
    Ok(())
}

// These three passes must agree on which objects describe the API. A JSON
// instance inside a schema can itself contain fields called "example" or
// "$ref". Traversing it would change constraints or publish unrelated schemas.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    OpenApi,
    Components,
    Responses,
    Response,
    Links,
    Link,
    Names,
    Schema,
    SchemaNames,
    Literal,
}

impl Context {
    fn component(section: &str) -> Self {
        match section {
            "schemas" => Self::Schema,
            "responses" => Self::Response,
            "links" => Self::Link,
            _ => Self::OpenApi,
        }
    }

    fn child(self, key: &str) -> Self {
        match self {
            Self::Components if key == "schemas" => Self::SchemaNames,
            Self::Components if key == "responses" => Self::Responses,
            Self::Components if key == "links" => Self::Links,
            Self::Components => Self::Names,
            Self::Links => Self::Link,
            Self::Link if matches!(key, "requestBody" | "parameters") => Self::Literal,
            Self::Link => Self::OpenApi,
            Self::Response if key == "links" => Self::Links,
            Self::Responses => Self::Response,
            Self::Names => Self::OpenApi,
            Self::SchemaNames => Self::Schema,
            Self::Schema => match key {
                "const" | "enum" | "default" | "discriminator" | "dependentRequired" => {
                    Self::Literal
                }
                "properties" | "patternProperties" | "$defs" | "definitions"
                | "dependentSchemas" | "dependencies" => Self::SchemaNames,
                "allOf"
                | "oneOf"
                | "anyOf"
                | "not"
                | "if"
                | "then"
                | "else"
                | "items"
                | "prefixItems"
                | "additionalItems"
                | "contains"
                | "unevaluatedItems"
                | "additionalProperties"
                | "unevaluatedProperties"
                | "propertyNames"
                | "contentSchema" => Self::Schema,
                _ => Self::OpenApi,
            },
            Self::OpenApi | Self::Response => match key {
                "responses" => Self::Responses,
                "components" => Self::Components,
                "schema" => Self::Schema,
                "security" | "scopes" | "paths" | "headers" | "content" | "encoding"
                | "callbacks" | "webhooks" => Self::Names,
                _ => Self::OpenApi,
            },
            Self::Literal => Self::Literal,
        }
    }

    fn keywords(self) -> bool {
        matches!(
            self,
            Self::OpenApi | Self::Schema | Self::Response | Self::Link
        )
    }
}

// Discriminator mapping keys are instance values, even when named "example"
// or "$ref". Only their destinations add dependencies to the public schema.
fn visit_mapping(
    mapping: &Value,
    visit: &mut impl FnMut(&str) -> Result<(), OpenApiError>,
) -> Result<(), OpenApiError> {
    let entries = mapping.as_object().ok_or(OpenApiError::InvalidMapping)?;
    for target in entries.values() {
        let value = target.as_str().ok_or(OpenApiError::InvalidMapping)?;
        let name = value.strip_prefix("#/components/schemas/").unwrap_or(value);
        if name.is_empty()
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err(OpenApiError::InvalidMapping);
        }
        visit(&format!("#/components/schemas/{name}"))?;
    }
    Ok(())
}

fn visit_refs(
    value: &Value,
    context: Context,
    scoped: bool,
    visit: &mut impl FnMut(&str) -> Result<(), OpenApiError>,
) -> Result<(), OpenApiError> {
    match value {
        _ if context == Context::Literal => {}
        Value::Object(map) => {
            // A nested $id establishes a different resource root for fragments.
            // Never resolve its pointers against the outer OpenAPI document.
            let scoped = scoped || (context == Context::Schema && map.contains_key("$id"));
            if context == Context::Schema {
                if map.contains_key("$recursiveRef") {
                    return Err(OpenApiError::UnsupportedSchemaReference);
                }
                if let Some(mapping) = map.get("discriminator").and_then(|d| d.get("mapping")) {
                    visit_mapping(mapping, visit)?;
                }
            }
            for (key, child) in map {
                if (context.keywords() && key == "$ref")
                    || (context == Context::Schema && key == "$dynamicRef")
                {
                    let target = child.as_str().ok_or(OpenApiError::InvalidDocument)?;
                    if scoped || (target.starts_with('#') && !target.starts_with("#/")) {
                        return Err(OpenApiError::UnsupportedSchemaReference);
                    }
                    visit(target)?;
                } else {
                    visit_refs(child, context.child(key), scoped, visit)?;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                visit_refs(item, context, scoped, visit)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_all_refs(document: &Value) -> Result<(), OpenApiError> {
    visit_refs(document, Context::OpenApi, false, &mut |target| {
        resolve_local_ref_chain(document, target).map(|_| ())
    })
}

fn resolve_local_ref_chain<'a>(
    document: &'a Value,
    initial_ref: &str,
) -> Result<&'a Value, OpenApiError> {
    let mut current_ref = initial_ref.to_owned();
    let mut visited = BTreeSet::new();
    for _ in 0..MAX_REF_CHAIN_HOPS {
        if !current_ref.starts_with('#') {
            return Err(OpenApiError::ExternalReference);
        }
        if !current_ref.starts_with("#/") {
            return Err(OpenApiError::UnresolvedReference);
        }
        if !visited.insert(current_ref.clone()) {
            return Err(OpenApiError::UnresolvedReference);
        }
        let target = resolve_json_pointer(document, &current_ref)?;
        if let Some(next_ref) = target
            .as_object()
            .and_then(|object| object.get("$ref").or_else(|| object.get("$dynamicRef")))
            .and_then(Value::as_str)
        {
            current_ref = next_ref.to_owned();
        } else {
            return Ok(target);
        }
    }
    Err(OpenApiError::UnresolvedReference)
}

fn resolve_json_pointer<'a>(
    document: &'a Value,
    reference: &str,
) -> Result<&'a Value, OpenApiError> {
    let pointer = reference
        .strip_prefix("#/")
        .ok_or(OpenApiError::UnresolvedReference)?;
    let mut current = document;
    for raw_segment in pointer.split('/') {
        let segment = unescape_json_pointer_segment(raw_segment)?;
        current = match current {
            Value::Object(map) => map.get(&segment).ok_or(OpenApiError::UnresolvedReference)?,
            Value::Array(items) => {
                let index = parse_json_pointer_array_index(&segment)?;
                items.get(index).ok_or(OpenApiError::UnresolvedReference)?
            }
            _ => return Err(OpenApiError::UnresolvedReference),
        };
    }
    Ok(current)
}

fn unescape_json_pointer_segment(segment: &str) -> Result<String, OpenApiError> {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => return Err(OpenApiError::UnresolvedReference),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_json_pointer_array_index(segment: &str) -> Result<usize, OpenApiError> {
    if segment == "0" {
        return Ok(0);
    }
    let bytes = segment.as_bytes();
    if bytes.is_empty() || !matches!(bytes[0], b'1'..=b'9') || !bytes.iter().all(u8::is_ascii_digit)
    {
        return Err(OpenApiError::UnresolvedReference);
    }
    segment
        .parse::<usize>()
        .map_err(|_| OpenApiError::UnresolvedReference)
}

fn parse_contract_iri(contract_url: &str) -> Result<Iri<&str>, OpenApiError> {
    if contract_url.chars().count() > 4096 || contract_url.chars().any(char::is_whitespace) {
        return Err(OpenApiError::InvalidServer);
    }
    let iri = Iri::parse(contract_url).map_err(|_| OpenApiError::InvalidServer)?;
    let scheme = iri.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(OpenApiError::InvalidServer);
    }
    let Some(authority) = iri.authority() else {
        return Err(OpenApiError::InvalidServer);
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(OpenApiError::InvalidServer);
    }
    Ok(iri)
}

fn resolve_document_server_url(
    document: &Value,
    contract_iri: &Iri<&str>,
) -> Result<String, OpenApiError> {
    match resolve_servers_array(document.get("servers"), contract_iri)? {
        Some(url) => Ok(url),
        None => {
            // OpenAPI 3.1.1 §4.7.5: omitted or empty `servers` resolves against "/" from the contract URL.
            let root_ref = IriRef::parse("/").map_err(|_| OpenApiError::InvalidServer)?;
            let default_url = contract_iri
                .resolve(&root_ref)
                .map_err(|_| OpenApiError::InvalidServer)?
                .into_inner();
            if !valid_endpoint(&default_url) {
                return Err(OpenApiError::InvalidServer);
            }
            Ok(default_url)
        }
    }
}

fn resolve_servers_array(
    servers_value: Option<&Value>,
    contract_iri: &Iri<&str>,
) -> Result<Option<String>, OpenApiError> {
    let Some(value) = servers_value else {
        return Ok(None);
    };
    let servers = value.as_array().ok_or(OpenApiError::InvalidServer)?;
    if servers.is_empty() {
        return Ok(None);
    }
    let mut resolved_url: Option<String> = None;
    for entry in servers {
        let server = entry.as_object().ok_or(OpenApiError::InvalidServer)?;
        if server.contains_key("variables") {
            return Err(OpenApiError::InvalidServer);
        }
        let raw_url = server
            .get("url")
            .and_then(Value::as_str)
            .ok_or(OpenApiError::InvalidServer)?;
        if raw_url.is_empty()
            || raw_url.contains('{')
            || raw_url.contains('}')
            || raw_url.chars().any(char::is_whitespace)
        {
            return Err(OpenApiError::InvalidServer);
        }
        let iri_ref = IriRef::parse(raw_url).map_err(|_| OpenApiError::InvalidServer)?;
        let candidate = contract_iri
            .resolve(&iri_ref)
            .map_err(|_| OpenApiError::InvalidServer)?
            .into_inner();
        if !valid_endpoint(&candidate) {
            return Err(OpenApiError::InvalidServer);
        }
        match &resolved_url {
            Some(existing) if existing.trim_end_matches('/') != candidate.trim_end_matches('/') => {
                return Err(OpenApiError::InvalidServer);
            }
            Some(_) => {}
            None => resolved_url = Some(candidate),
        }
    }
    Ok(resolved_url)
}

fn check_server_override(
    override_servers: Option<&Value>,
    contract_iri: &Iri<&str>,
    document_server_url: &str,
) -> Result<(), OpenApiError> {
    if resolve_servers_array(override_servers, contract_iri)?.is_some_and(|override_url| {
        override_url.trim_end_matches('/') != document_server_url.trim_end_matches('/')
    }) {
        return Err(OpenApiError::InvalidServer);
    }
    Ok(())
}

fn validate_source_servers_for_projection(
    servers_value: Option<&Value>,
    placeholder_base: &Iri<&str>,
) -> Result<Option<Value>, OpenApiError> {
    let Some(value) = servers_value else {
        return Ok(None);
    };
    let _ = resolve_servers_array(Some(value), placeholder_base)?;
    let arr = value.as_array().ok_or(OpenApiError::InvalidServer)?;
    if arr.is_empty() {
        return Ok(None);
    }
    Ok(Some(value.clone()))
}

fn collect_security_scheme_names(
    security_value: &Value,
    schemes: &mut BTreeSet<String>,
) -> Result<(), OpenApiError> {
    let requirements = security_value
        .as_array()
        .ok_or(OpenApiError::InvalidDocument)?;
    for requirement in requirements {
        let map = requirement
            .as_object()
            .ok_or(OpenApiError::InvalidDocument)?;
        for name in map.keys() {
            schemes.insert(name.clone());
        }
    }
    Ok(())
}

// A callback is a map of runtime expressions to path items. Follow only
// callbacks reached from retained operations. A callback can refer back to
// itself through another operation, so walk references once per object kind.
fn operation_security<'a>(
    document: &'a Value,
    paths: &'a Map<String, Value>,
    schemes: &mut BTreeSet<String>,
) -> Result<bool, OpenApiError> {
    #[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
    enum Kind {
        PathItem,
        Callback,
    }
    let mut pending = Vec::new();
    for (path, item) in paths {
        if path.starts_with('/') {
            pending.push((Kind::PathItem, item));
        }
    }
    let mut visited = BTreeSet::new();
    let mut inherits = false;
    while let Some((kind, value)) = pending.pop() {
        let object = value.as_object().ok_or(OpenApiError::InvalidDocument)?;
        if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
            if visited.insert((kind, reference)) {
                pending.push((kind, resolve_json_pointer(document, reference)?));
            }
        }
        for (key, child) in object {
            if key == "$ref" || key.starts_with("x-") {
                continue;
            }
            if kind == Kind::Callback {
                // OpenAPI 3.1 Reference Objects may also carry these annotations.
                if !matches!(key.as_str(), "description" | "summary") {
                    pending.push((Kind::PathItem, child));
                }
                continue;
            }
            if !matches!(
                key.as_str(),
                "get" | "head" | "post" | "put" | "patch" | "delete" | "options" | "trace"
            ) {
                continue;
            }
            let operation = child.as_object().ok_or(OpenApiError::InvalidDocument)?;
            if let Some(security) = operation.get("security") {
                collect_security_scheme_names(security, schemes)?;
            } else {
                inherits = true;
            }
            if let Some(callbacks) = operation.get("callbacks") {
                let callbacks = callbacks.as_object().ok_or(OpenApiError::InvalidDocument)?;
                pending.extend(callbacks.values().map(|v| (Kind::Callback, v)));
            }
        }
    }
    Ok(inherits)
}

fn collect_reachable_components(
    projection: &Projection<'_>,
    projected_paths: &Value,
    security_schemes: &BTreeSet<String>,
) -> Result<Map<String, Value>, OpenApiError> {
    let mut worklist = VecDeque::new();
    enqueue_refs(projected_paths, Context::Names, &mut worklist)?;
    for scheme in security_schemes {
        worklist.push_back(("securitySchemes".to_owned(), scheme.clone()));
    }

    let source_components = projection
        .document
        .get("components")
        .and_then(Value::as_object);
    let mut seen = BTreeSet::new();
    let mut sections: BTreeMap<String, Map<String, Value>> = BTreeMap::new();

    while let Some((section, name)) = worklist.pop_front() {
        if !seen.insert((section.clone(), name.clone())) {
            continue;
        }
        let target = source_components
            .and_then(|components| components.get(&section))
            .and_then(Value::as_object)
            .and_then(|entries| entries.get(&name))
            .ok_or(OpenApiError::UnresolvedReference)?;
        let context = Context::component(&section);
        let mut cleaned = target.clone();
        projection.clean(&mut cleaned, context);
        enqueue_refs(&cleaned, context, &mut worklist)?;
        sections.entry(section).or_default().insert(name, cleaned);
    }

    let mut out = Map::new();
    for (section, entries) in sections {
        out.insert(section, Value::Object(entries));
    }
    Ok(out)
}

fn enqueue_refs(
    value: &Value,
    context: Context,
    worklist: &mut VecDeque<(String, String)>,
) -> Result<(), OpenApiError> {
    visit_refs(value, context, false, &mut |target| {
        if let Some(component) = parse_component_ref(target)? {
            worklist.push_back(component);
        }
        Ok(())
    })
}

fn parse_component_ref(reference: &str) -> Result<Option<(String, String)>, OpenApiError> {
    let Some(pointer) = reference.strip_prefix("#/") else {
        return Ok(None);
    };
    let mut segments = pointer.split('/');
    let Some(first) = segments.next() else {
        return Ok(None);
    };
    if unescape_json_pointer_segment(first)? != "components" {
        return Ok(None);
    }
    let Some(section) = segments.next() else {
        return Err(OpenApiError::UnresolvedReference);
    };
    let Some(name) = segments.next() else {
        return Err(OpenApiError::UnresolvedReference);
    };
    Ok(Some((
        unescape_json_pointer_segment(section)?,
        unescape_json_pointer_segment(name)?,
    )))
}

struct Projection<'a> {
    document: &'a Value,
    ids: &'a BTreeSet<&'a str>,
    operation_refs: BTreeSet<String>,
}

impl Projection<'_> {
    // Links are optional navigation. Never pull extra operations into the
    // selection to satisfy one, or leave behind a pointer to an omitted path.
    fn keeps_link(&self, link: &Value) -> bool {
        let target = match link.get("$ref").and_then(Value::as_str) {
            Some(reference) => match resolve_local_ref_chain(self.document, reference) {
                Ok(resolved) => resolved,
                Err(_) => return false,
            },
            None => link,
        };
        match (target.get("operationId"), target.get("operationRef")) {
            (Some(Value::String(id)), None) => self.ids.contains(id.as_str()),
            (None, Some(Value::String(reference))) => self.operation_refs.contains(reference),
            _ => false,
        }
    }

    fn clean(&self, value: &mut Value, context: Context) {
        match value {
            _ if context == Context::Literal => {}
            Value::Object(map) => {
                if context == Context::Response {
                    if let Some(links) = map.get_mut("links").and_then(Value::as_object_mut) {
                        links.retain(|_, link| self.keeps_link(link));
                        if links.is_empty() {
                            map.remove("links");
                        }
                    }
                }
                if context.keywords() {
                    map.remove("example");
                    map.remove("examples");
                }
                for (key, child) in map {
                    self.clean(child, context.child(key));
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.clean(item, context);
                }
            }
            _ => {}
        }
    }
}

// Compare the written authority so abbreviated or normalized loopback aliases
// never qualify for the cleartext development exception.
fn valid_endpoint(value: &str) -> bool {
    if value.chars().count() > 4096 || value.chars().any(char::is_whitespace) {
        return false;
    }
    let Ok(endpoint) = Iri::parse(value) else {
        return false;
    };
    let Some(authority) = endpoint.authority() else {
        return false;
    };
    if authority.contains('@')
        || endpoint.path().contains("//")
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => {
            if port.parse::<u16>().is_err() {
                return false;
            }
            host
        }
        _ => authority,
    };
    !host.is_empty()
        && (endpoint.scheme() == "https"
            || (endpoint.scheme() == "http" && matches!(host, "localhost" | "127.0.0.1" | "[::1]")))
}

fn valid_operation_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn validate_summary(summary: &Value) -> Result<String, OpenApiError> {
    let text = summary.as_str().ok_or(OpenApiError::InvalidSummary)?;
    if text.trim().is_empty()
        || text.chars().count() > 512
        || text
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return Err(OpenApiError::InvalidSummary);
    }
    Ok(text.to_owned())
}

fn path_shape(path: &str) -> Vec<&str> {
    path.split('/')
        .map(|segment| {
            if parameter(segment).is_some() {
                "{}"
            } else {
                segment
            }
        })
        .collect()
}

fn parameter(segment: &str) -> Option<&str> {
    segment.strip_prefix('{')?.strip_suffix('}')
}

fn valid_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    let mut parameters = BTreeSet::new();
    path.len() <= 2048
        && path.split('/').skip(1).all(|segment| {
            let name = match parameter(segment) {
                Some(name) if name.len() <= 128 && parameters.insert(name) => name,
                Some(_) => return false,
                None => segment,
            };
            !matches!(name, "" | "." | "..")
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(&byte))
        })
}
