// SPDX-License-Identifier: Apache-2.0
//! Explicitly selected public operation descriptions. OpenAPI is an input to
//! catalog rendering only. Neither servers nor references supply endpoints.

use std::collections::{BTreeMap, BTreeSet};

use oxiri::Iri;
use registry_platform_canonical_json::parse_json_preserving_integers;
use serde_json::{json, Value};
use thiserror::Error;

use crate::{render_catalog, sha256_uri, CompiledMetadata};

/// Bound each input before reading and again before decoding.
pub const MAX_OPENAPI_BYTES: usize = 4 * 1024 * 1024;

/// One local OpenAPI document and its public operation allowlist.
#[derive(Clone, Copy)]
pub struct OpenApiSelection<'a> {
    pub service_id: &'a str,
    pub openapi: &'a [u8],
    pub operation_ids: &'a [&'a str],
}

/// Failures never include values from a potentially private source document.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OperationError {
    #[error("Select an existing data service by its Manifest id.")]
    UnknownService,
    #[error("Provide only one OpenAPI document per data service.")]
    DuplicateService,
    #[error("Set an HTTPS endpointUrl of at most 4096 characters without credentials, query, fragment or empty path segments. HTTP is allowed only on localhost, 127.0.0.1 or [::1].")]
    MissingEndpoint,
    #[error("Use an OpenAPI JSON file of at most 4 MiB.")]
    TooLarge,
    #[error("Supply one OpenAPI 3.0.x or 3.1.x JSON document with a paths object and no duplicate keys.")]
    InvalidDocument,
    #[error("Inline OpenAPI path items and operations instead of using $ref there.")]
    Reference,
    #[error(
        "Use lower-case OpenAPI methods, standard path item fields or x- extensions under paths."
    )]
    InvalidMethod,
    #[error(
        "Use distinct OpenAPI paths. Changing only a template parameter name leaves the same path."
    )]
    AmbiguousPath,
    #[error("Select 1 to 256 distinct operationId values per data service.")]
    InvalidSelection,
    #[error("Use 1 to 128 ASCII letters, digits, dots, underscores or hyphens for each selected operationId.")]
    InvalidId,
    #[error("Use a unique operationId for each OpenAPI operation.")]
    DuplicateId,
    #[error("Check that each selected operationId occurs in a supported method under paths.")]
    UnknownId,
    #[error("Use a path of at most 2048 characters starting with / and containing only unreserved segments or distinct whole {{name}} parameters.")]
    InvalidPath,
    #[error("Omit the operation summary or supply 1 to 512 characters of public text on one line without controls.")]
    InvalidSummary,
}

/// Render the usual catalog, adding descriptions only to named data services.
/// The digest binds the exact input bytes, including unselected operations.
pub fn render_catalog_with_operations<'a>(
    compiled: &CompiledMetadata,
    selections: impl IntoIterator<Item = OpenApiSelection<'a>>,
) -> Result<Value, OperationError> {
    let mut catalog = render_catalog(compiled);
    for selection in selections {
        let service = catalog
            .get_mut("data_services")
            .and_then(Value::as_array_mut)
            .and_then(|services| {
                services
                    .iter_mut()
                    .find(|s| s["id"] == selection.service_id)
            })
            .ok_or(OperationError::UnknownService)?;
        if service.get("operations").is_some() {
            return Err(OperationError::DuplicateService);
        }
        if !service["endpoint_url"].as_str().is_some_and(valid_endpoint) {
            return Err(OperationError::MissingEndpoint);
        }
        service["operations"] = Value::Array(extract(selection)?);
        service["openapi_digest"] = sha256_uri(selection.openapi).into();
    }
    Ok(catalog)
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

fn extract(selection: OpenApiSelection<'_>) -> Result<Vec<Value>, OperationError> {
    if selection.openapi.len() > MAX_OPENAPI_BYTES {
        return Err(OperationError::TooLarge);
    }
    if !(1..=256).contains(&selection.operation_ids.len()) {
        return Err(OperationError::InvalidSelection);
    }
    let ids: BTreeSet<_> = selection.operation_ids.iter().copied().collect();
    if ids.len() != selection.operation_ids.len() {
        return Err(OperationError::InvalidSelection);
    }
    if ids.iter().any(|id| {
        !(1..=128).contains(&id.len())
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    }) {
        return Err(OperationError::InvalidId);
    }
    // Hash the original bytes, never a numeric conversion of schema examples.
    let document = parse_json_preserving_integers(selection.openapi)
        .map_err(|_| OperationError::InvalidDocument)?;
    let version = document["openapi"]
        .as_str()
        .ok_or(OperationError::InvalidDocument)?;
    if !version
        .strip_prefix("3.0.")
        .or_else(|| version.strip_prefix("3.1."))
        .is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(OperationError::InvalidDocument);
    }
    let paths = document["paths"]
        .as_object()
        .ok_or(OperationError::InvalidDocument)?;
    let mut seen_paths = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut selected = BTreeMap::new();
    for (path, item) in paths {
        if path.starts_with("x-") {
            continue;
        }
        if !path.starts_with('/') {
            return Err(OperationError::InvalidDocument);
        }
        let item = item.as_object().ok_or(OperationError::InvalidDocument)?;
        let shape = path
            .split('/')
            .map(|s| if parameter(s).is_some() { "{}" } else { s })
            .collect::<Vec<_>>();
        if !seen_paths.insert(shape) {
            return Err(OperationError::AmbiguousPath);
        }
        for (method, operation) in item {
            match method.as_str() {
                "get" | "head" | "post" | "put" | "patch" | "delete" | "options" | "trace" => (),
                "parameters" | "servers" | "summary" | "description" => continue,
                "$ref" => return Err(OperationError::Reference),
                key if key.starts_with("x-") => continue,
                _ => return Err(OperationError::InvalidMethod),
            }
            if !operation.is_object() {
                return Err(OperationError::InvalidDocument);
            }
            if operation.get("$ref").is_some() {
                return Err(OperationError::Reference);
            }
            let Some(id) = operation.get("operationId") else {
                continue;
            };
            let id = id.as_str().ok_or(OperationError::InvalidDocument)?;
            if !seen_ids.insert(id) {
                return Err(OperationError::DuplicateId);
            }
            if ids.contains(id) {
                selected.insert(id, describe(id, method, path, operation)?);
            }
        }
    }
    if selected.len() != ids.len() {
        return Err(OperationError::UnknownId);
    }
    Ok(selected.into_values().collect())
}

fn describe(
    id: &str,
    method: &str,
    path: &str,
    operation: &Value,
) -> Result<Value, OperationError> {
    if !valid_path(path) {
        return Err(OperationError::InvalidPath);
    }
    let mut description = json!({
        "operation_id": id,
        "method": method.to_ascii_uppercase(),
        "path": path,
    });
    if let Some(summary) = operation.get("summary") {
        let text = summary.as_str().ok_or(OperationError::InvalidSummary)?;
        if text.trim().is_empty()
            || text.chars().count() > 512
            || text
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        {
            return Err(OperationError::InvalidSummary);
        }
        description["summary"] = summary.clone();
    }
    Ok(description)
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
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        })
}
