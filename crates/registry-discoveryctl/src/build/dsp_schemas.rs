// SPDX-License-Identifier: Apache-2.0
//! Offline Eclipse Dataspace Protocol 2025-1 Draft 2019-09 schemas and pinned
//! JSON-LD 1.1 contexts. No network resolution is ever permitted.

use std::sync::{Arc, OnceLock};

use jsonschema::{Draft, JSONSchema, SchemaResolver, SchemaResolverError};
use oxjsonld::{JsonLdLoadDocumentOptions, JsonLdRemoteDocument};
use serde_json::Value;
use thiserror::Error;
use url::Url;

use super::BuildError;

pub(super) const DSP_CONTEXT: &str = "https://w3id.org/dspace/2025/1/context.jsonld";
pub(super) const DSP_ODRL_CONTEXT: &str = "https://w3id.org/dspace/2025/1/odrl-profile.jsonld";
pub(super) const MAX_DSP_JSON_DEPTH: usize = 64;

const CONTEXT_SCHEMA_ID: &str = "https://w3id.org/dspace/2025/1/common/context-schema.json";
const PROTOCOL_VERSION_SCHEMA_ID: &str =
    "https://w3id.org/dspace/2025/1/common/protocol-version-schema.json";
const CONTRACT_SCHEMA_ID: &str = "https://w3id.org/dspace/2025/1/negotiation/contract-schema.json";
const DATASET_SCHEMA_ID: &str = "https://w3id.org/dspace/2025/1/catalog/dataset-schema.json";
const CATALOG_SCHEMA_ID: &str = "https://w3id.org/dspace/2025/1/catalog/catalog-schema.json";
const CATALOG_ERROR_SCHEMA_ID: &str =
    "https://w3id.org/dspace/2025/1/catalog/catalog-error-schema.json";

const CONTEXT_SCHEMA_RAW: &str =
    include_str!("../../../../products/discovery/dsp/2025-1-err2/common/context-schema.json");
const PROTOCOL_VERSION_SCHEMA_RAW: &str = include_str!(
    "../../../../products/discovery/dsp/2025-1-err2/common/protocol-version-schema.json"
);
const CONTRACT_SCHEMA_RAW: &str =
    include_str!("../../../../products/discovery/dsp/2025-1-err2/negotiation/contract-schema.json");
const DATASET_SCHEMA_RAW: &str =
    include_str!("../../../../products/discovery/dsp/2025-1-err2/catalog/dataset-schema.json");
const CATALOG_SCHEMA_RAW: &str =
    include_str!("../../../../products/discovery/dsp/2025-1-err2/catalog/catalog-schema.json");
const CATALOG_ERROR_SCHEMA_RAW: &str = include_str!(
    "../../../../products/discovery/dsp/2025-1-err2/catalog/catalog-error-schema.json"
);

const DSPACE_CONTEXT_BYTES: &[u8] =
    include_bytes!("../../../../products/discovery/dsp/2025-1-err2/context/dspace.jsonld");
const ODRL_CONTEXT_BYTES: &[u8] =
    include_bytes!("../../../../products/discovery/dsp/2025-1-err2/context/odrl.jsonld");

#[derive(Debug, Error)]
#[error("external schema resolution is disabled for pinned DSP 2025-1 schemas")]
struct ExternalSchemaDisabled;

struct NoExternalResolver;

impl SchemaResolver for NoExternalResolver {
    fn resolve(
        &self,
        _root_schema: &Value,
        _url: &Url,
        _original_reference: &str,
    ) -> Result<Arc<Value>, SchemaResolverError> {
        Err(ExternalSchemaDisabled.into())
    }
}

#[derive(Debug, Error)]
#[error("remote JSON-LD context is not pinned for DSP 2025-1")]
struct UnpinnedContextError;

fn parse_pinned(raw: &str) -> Value {
    serde_json::from_str(raw).expect("pinned DSP 2025-1 schema is valid JSON")
}

fn compile_schema(root_raw: &str) -> JSONSchema {
    let root = parse_pinned(root_raw);
    let mut options = JSONSchema::options();
    options
        .with_draft(Draft::Draft201909)
        .with_resolver(NoExternalResolver)
        .with_document(
            CONTEXT_SCHEMA_ID.to_owned(),
            parse_pinned(CONTEXT_SCHEMA_RAW),
        )
        .with_document(
            PROTOCOL_VERSION_SCHEMA_ID.to_owned(),
            parse_pinned(PROTOCOL_VERSION_SCHEMA_RAW),
        )
        .with_document(
            CONTRACT_SCHEMA_ID.to_owned(),
            parse_pinned(CONTRACT_SCHEMA_RAW),
        )
        .with_document(
            DATASET_SCHEMA_ID.to_owned(),
            parse_pinned(DATASET_SCHEMA_RAW),
        )
        .with_document(
            CATALOG_SCHEMA_ID.to_owned(),
            parse_pinned(CATALOG_SCHEMA_RAW),
        )
        .with_document(
            CATALOG_ERROR_SCHEMA_ID.to_owned(),
            parse_pinned(CATALOG_ERROR_SCHEMA_RAW),
        );
    options
        .compile(&root)
        .expect("pinned DSP 2025-1 schema compiles offline as Draft 2019-09")
}

fn version_schema() -> &'static JSONSchema {
    static SCHEMA: OnceLock<JSONSchema> = OnceLock::new();
    SCHEMA.get_or_init(|| compile_schema(PROTOCOL_VERSION_SCHEMA_RAW))
}

fn catalog_schema() -> &'static JSONSchema {
    static SCHEMA: OnceLock<JSONSchema> = OnceLock::new();
    SCHEMA.get_or_init(|| compile_schema(CATALOG_SCHEMA_RAW))
}

fn dataset_schema() -> &'static JSONSchema {
    static SCHEMA: OnceLock<JSONSchema> = OnceLock::new();
    SCHEMA.get_or_init(|| compile_schema(DATASET_SCHEMA_RAW))
}

fn catalog_error_schema() -> &'static JSONSchema {
    static SCHEMA: OnceLock<JSONSchema> = OnceLock::new();
    SCHEMA.get_or_init(|| compile_schema(CATALOG_ERROR_SCHEMA_RAW))
}

pub(super) fn validate_version_response(value: &Value) -> bool {
    version_schema().is_valid(value)
}

pub(super) fn validate_catalog_response(value: &Value) -> bool {
    catalog_schema().is_valid(value)
}

pub(super) fn validate_dataset_response(value: &Value) -> bool {
    dataset_schema().is_valid(value)
}

pub(super) fn validate_catalog_error(value: &Value) -> bool {
    catalog_error_schema().is_valid(value)
}

/// Offline JSON-LD document loader serving only the two pinned DSP 2025-1 contexts.
pub(super) fn load_pinned_dsp_context(
    url: &str,
    _options: &JsonLdLoadDocumentOptions,
) -> Result<JsonLdRemoteDocument, Box<dyn std::error::Error + Send + Sync>> {
    match url {
        DSP_CONTEXT => Ok(JsonLdRemoteDocument {
            document: DSPACE_CONTEXT_BYTES.to_vec(),
            document_url: DSP_CONTEXT.to_owned(),
        }),
        DSP_ODRL_CONTEXT => Ok(JsonLdRemoteDocument {
            document: ODRL_CONTEXT_BYTES.to_vec(),
            document_url: DSP_ODRL_CONTEXT.to_owned(),
        }),
        _ => Err(Box::new(UnpinnedContextError)),
    }
}

/// Reject any unexpected remote JSON-LD `@context` or `@import` IRI and enforce
/// a strict nesting depth bound before JSON-LD expansion.
pub(super) fn verify_dsp_contexts(value: &Value) -> Result<(), BuildError> {
    walk_value(value, 0)
}

fn walk_value(value: &Value, depth: usize) -> Result<(), BuildError> {
    if depth > MAX_DSP_JSON_DEPTH {
        return Err(BuildError::Description);
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "@context" {
                    verify_context_value(child, depth + 1)?;
                } else {
                    walk_value(child, depth + 1)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                walk_value(item, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn verify_context_value(value: &Value, depth: usize) -> Result<(), BuildError> {
    if depth > MAX_DSP_JSON_DEPTH {
        return Err(BuildError::Description);
    }
    match value {
        Value::String(iri) => {
            if iri == DSP_CONTEXT {
                Ok(())
            } else {
                Err(BuildError::RemoteContext)
            }
        }
        Value::Array(entries) => {
            for entry in entries {
                match entry {
                    Value::String(iri) => {
                        if iri != DSP_CONTEXT {
                            return Err(BuildError::RemoteContext);
                        }
                    }
                    Value::Object(map) => verify_inline_context_object(map, depth + 1)?,
                    _ => return Err(BuildError::Description),
                }
            }
            Ok(())
        }
        Value::Object(map) => verify_inline_context_object(map, depth + 1),
        _ => Err(BuildError::Description),
    }
}

fn verify_inline_context_object(
    map: &serde_json::Map<String, Value>,
    depth: usize,
) -> Result<(), BuildError> {
    if depth > MAX_DSP_JSON_DEPTH {
        return Err(BuildError::Description);
    }
    for (key, value) in map {
        if key == "@import" {
            match value.as_str() {
                Some(DSP_ODRL_CONTEXT) => {}
                Some(_) => return Err(BuildError::RemoteContext),
                None => return Err(BuildError::Description),
            }
        } else if key == "@context" {
            verify_context_value(value, depth + 1)?;
        } else if let Value::Object(nested) = value {
            verify_inline_context_object(nested, depth + 1)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn pinned_dsp_schemas_compile_offline_and_enforce_normative_shapes() {
        assert!(validate_version_response(&json!({
            "protocolVersions": [
                {"version": "2025-1", "path": "/protocol", "binding": "HTTPS"}
            ]
        })));
        assert!(!validate_version_response(&json!({
            "protocolVersions": []
        })));

        // Minimal empty catalog omits `dataset`.
        assert!(validate_catalog_response(&json!({
            "@context": [DSP_CONTEXT],
            "@id": "urn:example:catalog",
            "@type": "Catalog",
            "participantId": "urn:example:participant",
            "service": [{
                "@id": "urn:example:service",
                "@type": "DataService",
                "endpointURL": "https://connector.example/protocol"
            }]
        })));

        // Empty `dataset: []` is refused by the official DSP schema.
        assert!(!validate_catalog_response(&json!({
            "@context": [DSP_CONTEXT],
            "@id": "urn:example:catalog",
            "@type": "Catalog",
            "participantId": "urn:example:participant",
            "dataset": []
        })));

        // Offer with `target` is refused by contract-schema.json.
        assert!(!validate_dataset_response(&json!({
            "@context": [DSP_CONTEXT],
            "@id": "urn:example:dataset:1",
            "@type": "Dataset",
            "hasPolicy": [{
                "@id": "urn:example:offer:1",
                "@type": "Offer",
                "target": "urn:example:dataset:1",
                "permission": [{"action": "use"}]
            }],
            "distribution": [{
                "@type": "Distribution",
                "format": "HttpData-PULL",
                "accessService": "urn:example:service"
            }]
        })));

        assert!(validate_catalog_error(&json!({
            "@context": [DSP_CONTEXT],
            "@type": "CatalogError",
            "code": "400"
        })));
    }

    #[test]
    fn dsp_context_verifier_and_loader_allow_only_pinned_contexts() {
        assert!(verify_dsp_contexts(&json!({
            "@context": [DSP_CONTEXT, {"ex": "https://example.org/"}]
        }))
        .is_ok());
        assert!(matches!(
            verify_dsp_contexts(&json!({"@context": ["https://attacker.invalid/context.jsonld"]})),
            Err(BuildError::RemoteContext)
        ));
        assert!(matches!(
            verify_dsp_contexts(&json!({
                "@context": [DSP_CONTEXT, {"@import": "https://attacker.invalid/import.jsonld"}]
            })),
            Err(BuildError::RemoteContext)
        ));

        let opts = JsonLdLoadDocumentOptions {
            request_profile: oxjsonld::JsonLdProfileSet::empty(),
        };
        assert!(load_pinned_dsp_context(DSP_CONTEXT, &opts).is_ok());
        assert!(load_pinned_dsp_context(DSP_ODRL_CONTEXT, &opts).is_ok());
        assert!(load_pinned_dsp_context("https://attacker.invalid/ctx", &opts).is_err());
    }
}
