//! Deterministic public-contract generation for Evidence Version 1.
//!
//! The generated files are release artifacts. This module is their source,
//! together with the Evidence payload schema the portable
//! `registry-evidence-verifier` crate owns, and deliberately has no dependency
//! on a deployment bundle.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use jsonschema::{Draft, JSONSchema};
use registry_evidence_verifier::contracts::{
    evidence_schema, ContractValidationError, EVIDENCE_SCHEMA_ID, REQUEST_NONCE_PATTERN,
    SCHEMA_DIALECT,
};
use registry_evidence_verifier::model::EvidenceRequestBatchResponse;
use schemars::JsonSchema;
use serde_json::{json, Value};
use thiserror::Error;

use crate::{
    config::MAXIMUM_HOLDER_BOUND_BATCH_SIZE,
    model::{
        Evidence, EvidenceDefinitions, EvidenceRequest, EvidenceRequestBatch, FlattenedJws,
        JwksDocument, SdJwtVcBatchEnvelope, UnsignedEvidenceEnvelope,
    },
    problem::ProblemCode,
    public_check::{PUBLIC_CHECK_ANSWER_SCHEMA, PUBLIC_CHECK_ROUTE},
    EVIDENCE_REQUEST_BATCH_MEDIA_TYPE, EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
    EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE, SD_JWT_VC_BATCH_SCHEMA_V1,
};

/// Evidence payload validation belongs to verification, which the portable
/// crate owns. The runtime exercises it from its own tests.
#[cfg(test)]
pub(crate) use registry_evidence_verifier::contracts::evidence_contract_accepts;

pub const OPENAPI_FILE: &str = "registry-evidence.openapi.json";
pub const REQUEST_SCHEMA_FILE: &str = "evidence-request-v1.schema.json";
pub const REQUEST_BATCH_SCHEMA_FILE: &str = "evidence-request-batch-v1.schema.json";
pub const REQUEST_BATCH_RESPONSE_SCHEMA_FILE: &str =
    "evidence-request-batch-response-v1.schema.json";
pub const EVIDENCE_SCHEMA_FILE: &str = "evidence-v1.schema.json";
pub const DEFINITIONS_SCHEMA_FILE: &str = "evidence-definitions-v1.schema.json";
pub const JWS_SCHEMA_FILE: &str = "flattened-jws-v1.schema.json";
pub const UNSIGNED_ENVELOPE_SCHEMA_FILE: &str = "evidence-unsigned-envelope-v1.schema.json";
pub const SD_JWT_VC_BATCH_SCHEMA_FILE: &str = "sd-jwt-vc-batch-envelope-v1.schema.json";
pub const PROBLEM_SCHEMA_FILE: &str = "problem-v1.schema.json";
pub const JWKS_SCHEMA_FILE: &str = "jwks-v1.schema.json";
pub const PUBLIC_CHECK_REQUEST_SCHEMA_FILE: &str =
    "evidence-public-check-request-v1alpha1.schema.json";
pub const PUBLIC_CHECK_ANSWER_SCHEMA_FILE: &str =
    "evidence-public-check-answer-v1alpha1.schema.json";

/// The promised HTTP response documents, each published with
/// [`RESPONSE_EMISSION_NOTE`]. The signed and credential formats (the Evidence
/// payload, its flattened JWS, the unsigned envelope around the same core
/// object, and the SD-JWT VC batch envelope) keep their own closed formats.
const RESPONSE_SCHEMA_FILES: [&str; 4] = [
    REQUEST_BATCH_RESPONSE_SCHEMA_FILE,
    DEFINITIONS_SCHEMA_FILE,
    PROBLEM_SCHEMA_FILE,
    JWKS_SCHEMA_FILE,
];
/// A closed response schema lists what one release emits; a later minor
/// release may add members, which consumers ignore.
const RESPONSE_EMISSION_NOTE: &str = "This closed schema describes exactly what one release emits. A later minor release may add members, so a consumer ignores members it does not know instead of rejecting the response.";

const REQUEST_SCHEMA_ID: &str = "https://registrystack.org/schemas/evidence/request-v1.json";
const REQUEST_BATCH_SCHEMA_ID: &str =
    "https://registrystack.org/schemas/evidence/request-batch-v1.json";
const REQUEST_BATCH_RESPONSE_SCHEMA_ID: &str =
    "https://registrystack.org/schemas/evidence/request-batch-response-v1.json";
const DEFINITIONS_SCHEMA_ID: &str =
    "https://registrystack.org/schemas/evidence/definitions-v1.json";
const JWS_SCHEMA_ID: &str = "https://registrystack.org/schemas/evidence/flattened-jws-v1.json";
const UNSIGNED_ENVELOPE_SCHEMA_ID: &str =
    "https://registrystack.org/schemas/evidence/unsigned-envelope-v1.json";
const SD_JWT_VC_BATCH_SCHEMA_ID: &str =
    "https://registrystack.org/schemas/evidence/sd-jwt-vc-batch-envelope-v1.json";
const PROBLEM_SCHEMA_ID: &str = "https://registrystack.org/schemas/evidence/problem-v1.json";
const JWKS_SCHEMA_ID: &str = "https://registrystack.org/schemas/evidence/jwks-v1.json";
const PUBLIC_CHECK_REQUEST_SCHEMA_ID: &str =
    "https://registrystack.org/schemas/evidence/public-check-request-v1alpha1.json";
const PUBLIC_CHECK_ANSWER_SCHEMA_ID: &str =
    "https://registrystack.org/schemas/evidence/public-check-answer-v1alpha1.json";
const TRACE_ID_PATTERN: &str = "^(?!0{32}$)[0-9a-f]{32}$";
const TRACEPARENT_PATTERN: &str = "^00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}$";
/// Unpadded base64url encoding of exactly one 32-byte P-256 affine coordinate.
const HOLDER_KEY_COORDINATE_PATTERN: &str = "^[A-Za-z0-9_-]{43}$";
/// What a caller must send as `requestNonce`, stated on the property so an
/// OpenAPI reader sees it beside the pattern rather than only in a comment.
const REQUEST_NONCE_DESCRIPTION: &str = "32 bytes from a cryptographically secure random source, encoded as unpadded base64url (43 characters), generated anew for each request. Registry Evidence echoes it as requestNonce in the signed payload; compare that echo with the value you sent. A value in any other form is refused with request.nonce-invalid.";

static SERVED_OPENAPI: OnceLock<Option<String>> = OnceLock::new();
static REQUEST_VALIDATOR: OnceLock<Result<JSONSchema, ContractValidationError>> = OnceLock::new();
static REQUEST_BATCH_VALIDATOR: OnceLock<Result<JSONSchema, ContractValidationError>> =
    OnceLock::new();
static DEFINITIONS_VALIDATOR: OnceLock<Result<JSONSchema, ContractValidationError>> =
    OnceLock::new();

#[derive(Debug, Error)]
pub enum ContractGenerationError {
    #[error("generated contract serialization failed")]
    Serialization(#[from] serde_json::Error),
    #[error("generated contract output failed at {path}")]
    Output {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("generated contract no longer matches the public Rust wire type {type_name}")]
    ModelDrift { type_name: &'static str },
}

/// Generate every committed public contract, keyed by its stable filename.
pub fn documents() -> Result<BTreeMap<&'static str, String>, ContractGenerationError> {
    let request = request_schema();
    let request_batch = request_batch_schema();
    let request_batch_response = request_batch_response_schema();
    let evidence = evidence_schema();
    let definitions = definitions_schema();
    let jws = jws_schema();
    let unsigned = unsigned_envelope_schema();
    let batch = sd_jwt_vc_batch_envelope_schema();
    let problem = problem_schema();
    let jwks = jwks_schema();
    assert_model_shape::<EvidenceRequest>("EvidenceRequest", &request, true)?;
    assert_model_shape::<EvidenceRequestBatch>("EvidenceRequestBatch", &request_batch, true)?;
    assert_model_shape::<EvidenceRequestBatchResponse>(
        "EvidenceRequestBatchResponse",
        &request_batch_response,
        true,
    )?;
    assert_model_shape::<Evidence>("Evidence", &evidence, true)?;
    assert_model_shape::<EvidenceDefinitions>("EvidenceDefinitions", &definitions, true)?;
    assert_model_shape::<FlattenedJws>("FlattenedJws", &jws, false)?;
    assert_model_shape::<UnsignedEvidenceEnvelope>("UnsignedEvidenceEnvelope", &unsigned, false)?;
    assert_model_shape::<SdJwtVcBatchEnvelope>("SdJwtVcBatchEnvelope", &batch, false)?;
    assert_model_shape::<JwksDocument>("JwksDocument", &jwks, false)?;
    let openapi = openapi_document(
        &request,
        &request_batch,
        &request_batch_response,
        &evidence,
        &definitions,
        &jws,
        &unsigned,
        &batch,
        &problem,
        &jwks,
    );

    let values = [
        (REQUEST_SCHEMA_FILE, request),
        (REQUEST_BATCH_SCHEMA_FILE, request_batch),
        (REQUEST_BATCH_RESPONSE_SCHEMA_FILE, request_batch_response),
        (EVIDENCE_SCHEMA_FILE, evidence),
        (DEFINITIONS_SCHEMA_FILE, definitions),
        (JWS_SCHEMA_FILE, jws),
        (UNSIGNED_ENVELOPE_SCHEMA_FILE, unsigned),
        (SD_JWT_VC_BATCH_SCHEMA_FILE, batch),
        (PROBLEM_SCHEMA_FILE, problem),
        (JWKS_SCHEMA_FILE, jwks),
        (
            PUBLIC_CHECK_REQUEST_SCHEMA_FILE,
            public_check_request_schema(),
        ),
        (
            PUBLIC_CHECK_ANSWER_SCHEMA_FILE,
            public_check_answer_schema(),
        ),
        (OPENAPI_FILE, openapi),
    ];
    values
        .into_iter()
        .map(|(name, value)| {
            let value = if RESPONSE_SCHEMA_FILES.contains(&name) {
                with_emission_note(value)
            } else {
                value
            };
            Ok((name, pretty_json(&value)?))
        })
        .collect()
}

/// Append [`RESPONSE_EMISSION_NOTE`] to a published response schema's root
/// `$comment`. The OpenAPI document embeds the schemas without it.
fn with_emission_note(mut schema: Value) -> Value {
    if let Some(object) = schema.as_object_mut() {
        let comment = match object.get("$comment").and_then(Value::as_str) {
            Some(existing) => format!("{existing} {RESPONSE_EMISSION_NOTE}"),
            None => RESPONSE_EMISSION_NOTE.to_string(),
        };
        object.insert("$comment".to_string(), Value::String(comment));
    }
    schema
}

/// Write all generated contracts to an otherwise caller-owned directory.
pub fn write_documents(output: &Path) -> Result<(), ContractGenerationError> {
    fs::create_dir_all(output).map_err(|source| ContractGenerationError::Output {
        path: output.to_path_buf(),
        source,
    })?;
    for (name, contents) in documents()? {
        let path = output.join(name);
        fs::write(&path, contents)
            .map_err(|source| ContractGenerationError::Output { path, source })?;
    }
    Ok(())
}

/// The generated OpenAPI document the running service publishes.
///
/// It is built once from the same generator as [`documents`], so the served
/// description is the committed release artifact and cannot drift from it.
pub(crate) fn served_openapi_document() -> Option<&'static str> {
    SERVED_OPENAPI
        .get_or_init(|| {
            pretty_json(&openapi_document(
                &request_schema(),
                &request_batch_schema(),
                &request_batch_response_schema(),
                &evidence_schema(),
                &definitions_schema(),
                &jws_schema(),
                &unsigned_envelope_schema(),
                &sd_jwt_vc_batch_envelope_schema(),
                &problem_schema(),
                &jwks_schema(),
            ))
            .ok()
        })
        .as_deref()
}

/// Validate an inbound public request against the exact generated Version 1 schema.
pub(crate) fn request_contract_accepts(value: &Value) -> Result<bool, ContractValidationError> {
    contract_validator(&REQUEST_VALIDATOR, request_schema)
        .map(|validator| validator.is_valid(value))
}

/// Validate an inbound multi-subject request batch against the exact generated
/// Version 1 schema. Named selector-profile and nonce-canonicality checks still
/// follow this structural boundary in the runtime.
pub(crate) fn request_batch_contract_accepts(
    value: &Value,
) -> Result<bool, ContractValidationError> {
    contract_validator(&REQUEST_BATCH_VALIDATOR, request_batch_schema)
        .map(|validator| validator.is_valid(value))
}

/// Validate an outbound discovery response against the exact generated
/// Version 1 schema.
pub(crate) fn definitions_contract_accepts(value: &Value) -> Result<bool, ContractValidationError> {
    contract_validator(&DEFINITIONS_VALIDATOR, definitions_schema)
        .map(|validator| validator.is_valid(value))
}

fn contract_validator(
    cell: &'static OnceLock<Result<JSONSchema, ContractValidationError>>,
    schema: fn() -> Value,
) -> Result<&'static JSONSchema, ContractValidationError> {
    match cell.get_or_init(|| {
        JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .compile(&schema())
            .map_err(|_| ContractValidationError)
    }) {
        Ok(validator) => Ok(validator),
        Err(error) => Err(*error),
    }
}

fn assert_model_shape<T: JsonSchema>(
    type_name: &'static str,
    contract: &Value,
    compare_nested_properties: bool,
) -> Result<(), ContractGenerationError> {
    let derived = serde_json::to_value(schemars::schema_for!(T))?;
    let matches = if compare_nested_properties {
        property_groups(&derived) == property_groups(contract)
    } else {
        root_properties(&derived) == root_properties(contract)
    };
    if matches {
        Ok(())
    } else {
        Err(ContractGenerationError::ModelDrift { type_name })
    }
}

fn root_properties(value: &Value) -> Vec<String> {
    value
        .get("properties")
        .and_then(Value::as_object)
        .map(|properties| properties.keys().cloned().collect())
        .unwrap_or_default()
}

fn property_groups(value: &Value) -> Vec<Vec<String>> {
    fn visit(value: &Value, groups: &mut Vec<Vec<String>>) {
        match value {
            Value::Array(values) => {
                for value in values {
                    visit(value, groups);
                }
            }
            Value::Object(object) => {
                if let Some(properties) = object.get("properties").and_then(Value::as_object) {
                    groups.push(properties.keys().cloned().collect());
                }
                // An `if` subschema tests a member's value; it declares no
                // member, so it is not a property group of the wire type.
                for (keyword, value) in object {
                    if keyword != "if" {
                        visit(value, groups);
                    }
                }
            }
            _ => {}
        }
    }

    let mut groups = Vec::new();
    visit(value, &mut groups);
    groups.sort();
    groups
}

fn pretty_json(value: &Value) -> Result<String, serde_json::Error> {
    let mut rendered = serde_json::to_string_pretty(value)?;
    rendered.push('\n');
    Ok(rendered)
}

fn request_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": REQUEST_SCHEMA_ID,
        "title": "Evidence request Version 1",
        "type": "object",
        "additionalProperties": false,
        "required": ["requestNonce", "requirement", "purpose", "subjects"],
        "properties": {
            "requestNonce": {"type": "string", "pattern": REQUEST_NONCE_PATTERN, "description": REQUEST_NONCE_DESCRIPTION},
            "requirement": {"type": "string", "format": "uri", "minLength": 1, "maxLength": 512},
            "expectedConfigurationRevision": {"type": "string", "pattern": "^sha256:[a-f0-9]{64}$", "description": "Optional independent pin on the active definition revision. A mismatch refuses before authority resolution, credentials, or source I/O. Omission resolves the active revision carried by the assertion."},
            "purpose": {"type": "string", "pattern": "^[a-z][a-z0-9._:-]{0,127}$"},
            "subjects": {
                "type": "array", "minItems": 1, "maxItems": 8,
                "items": {"$ref": "#/$defs/subject"}
            },
            "holderKeys": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAXIMUM_HOLDER_BOUND_BATCH_SIZE,
                "items": {"$ref": "#/$defs/holder-key"}
            }
        },
        "$defs": {
            "subject": {
                "type": "object", "additionalProperties": false,
                "required": ["role", "selector"],
                "properties": {
                    "role": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"},
                    "selector": {"$ref": "#/$defs/selector"}
                }
            },
            "selector": {
                "type": "object", "additionalProperties": false,
                "required": ["profile"],
                "properties": {
                    "profile": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,127}$"},
                    "values": {
                        "type": "object", "minProperties": 1, "maxProperties": 16,
                        "propertyNames": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"},
                        "additionalProperties": {"$ref": "#/$defs/scalar-selector-value"}
                    }
                }
            },
            "scalar-selector-value": {
                "oneOf": [
                    {"type": "string", "minLength": 1, "maxLength": 512},
                    {"type": "integer", "minimum": -9007199254740991_i64, "maximum": 9007199254740991_i64},
                    {"type": "boolean"}
                ]
            },
            "holder-key": {
                "type": "object", "additionalProperties": false,
                "required": ["kty", "crv", "x", "y"],
                "properties": {
                    "kty": {"type": "string", "enum": ["EC"]},
                    "crv": {"type": "string", "enum": ["P-256"]},
                    "x": {"type": "string", "pattern": HOLDER_KEY_COORDINATE_PATTERN},
                    "y": {"type": "string", "pattern": HOLDER_KEY_COORDINATE_PATTERN},
                    "alg": {"type": "string", "enum": ["ES256"]},
                    "kid": {"type": "string", "minLength": 1, "maxLength": 256}
                }
            }
        },
        "$comment": "Named selector-profile validation follows this transport schema. The profile closes exact field names, scalar types, bounds, aggregate size, value origin, and source placements. Invalid selector material fails before credential acquisition or source access. requestNonce is the canonical unpadded base64url encoding of exactly 32 independently generated random bytes; a noncanonical final symbol is rejected by the runtime. Callers must not encode identifiers, selectors, secrets, or document digests into it. holderKeys is meaningful only to the credential response formats, where each key is echoed into the cnf claim of the credential issued for it; a single-credential request is an array of one. The keys never reach Rhai, source requests, or audit, and a key carrying any private member, a repeated RFC 7638 thumbprint, or a batch above the deployment's declared ceiling is rejected before credential acquisition or source access. Under a holder-bound requirement each key's thumbprint additionally scopes the subject binding of that key's own credential."
    })
}

fn request_batch_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": REQUEST_BATCH_SCHEMA_ID,
        "title": "Evidence multi-subject request batch Version 1",
        "type": "object",
        "additionalProperties": false,
        "required": ["requirement", "purpose", "items"],
        "properties": {
            "requirement": {"type": "string", "format": "uri", "minLength": 1, "maxLength": 512},
            "expectedConfigurationRevision": {"type": "string", "pattern": "^sha256:[a-f0-9]{64}$", "description": "Optional independent pin on the active definition revision. A mismatch refuses before authority resolution, credentials, or source I/O. Omission resolves the active revision carried by the assertion."},
            "purpose": {"type": "string", "pattern": "^[a-z][a-z0-9._:-]{0,127}$"},
            "items": {
                "type": "array",
                "minItems": 1,
                "maxItems": 16,
                "items": {"$ref": "#/$defs/item"}
            }
        },
        "$defs": {
            "item": {
                "type": "object",
                "additionalProperties": false,
                "required": ["requestNonce", "subjects"],
                "properties": {
                    "requestNonce": {"type": "string", "pattern": REQUEST_NONCE_PATTERN, "description": REQUEST_NONCE_DESCRIPTION},
                    "subjects": {
                        "type": "array", "minItems": 1, "maxItems": 8,
                        "items": {"$ref": "#/$defs/subject"}
                    }
                }
            },
            "subject": {
                "type": "object", "additionalProperties": false,
                "required": ["role", "selector"],
                "properties": {
                    "role": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"},
                    "selector": {"$ref": "#/$defs/selector"}
                }
            },
            "selector": {
                "type": "object", "additionalProperties": false,
                "required": ["profile"],
                "properties": {
                    "profile": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,127}$"},
                    "values": {
                        "type": "object", "minProperties": 1, "maxProperties": 16,
                        "propertyNames": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"},
                        "additionalProperties": {"$ref": "#/$defs/scalar-selector-value"}
                    }
                }
            },
            "scalar-selector-value": {
                "oneOf": [
                    {"type": "string", "minLength": 1, "maxLength": 512},
                    {"type": "integer", "minimum": -9007199254740991_i64, "maximum": 9007199254740991_i64},
                    {"type": "boolean"}
                ]
            }
        },
        "$comment": "Named selector-profile validation follows independently for every item. Every request nonce is the canonical unpadded base64url encoding of exactly 32 independently generated random bytes, and all nonces in one batch are pairwise distinct. Invalid or repeated nonce and selector material fails the outer request before source access. The authenticated access token supplies the audience common to all items. holderKeys is absent because holder-bound issuance batching remains a separate profile on POST /v1/evidence."
    })
}

fn request_batch_response_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": REQUEST_BATCH_RESPONSE_SCHEMA_ID,
        "title": "Evidence multi-subject request batch response Version 1",
        "type": "object",
        "additionalProperties": false,
        "required": ["schema", "type", "items"],
        "properties": {
            "schema": {"const": EVIDENCE_REQUEST_BATCH_SCHEMA_V1},
            "type": {"const": "EvidenceRequestBatchResponse"},
            "items": {
                "type": "array", "minItems": 1, "maxItems": 16,
                "items": {
                    "oneOf": [
                        {"$ref": "#/$defs/evidence-result"},
                        {"$ref": "#/$defs/unavailable-result"}
                    ]
                }
            }
        },
        "$defs": {
            "evidence-result": {
                "type": "object", "additionalProperties": false,
                "required": ["result", "evidence"],
                "properties": {
                    "result": {"const": "evidence"},
                    "evidence": {"$ref": "#/$defs/flattened-jws"}
                }
            },
            "unavailable-result": {
                "type": "object", "additionalProperties": false,
                "required": ["result"],
                "properties": {"result": {"const": "evidence-not-available"}}
            },
            "flattened-jws": {
                "type": "object", "additionalProperties": false,
                "required": ["protected", "payload", "signature"],
                "properties": {
                    "protected": {"type": "string", "minLength": 1, "pattern": "^[A-Za-z0-9_-]+$"},
                    "payload": {"type": "string", "minLength": 1, "pattern": "^[A-Za-z0-9_-]+$"},
                    "signature": {"type": "string", "pattern": "^[A-Za-z0-9_-]{86}$"}
                }
            }
        },
        "$comment": "Results are positional and one-for-one with the request. Available members are ordinary signed flattened JWS responses. Singular unavailable conditions become evidence-not-available. Mixed and all-unavailable envelopes return HTTP 200. Every other failure aborts the outer request, and a response above 1048576 serialized bytes is never released."
    })
}

fn definitions_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": DEFINITIONS_SCHEMA_ID,
        "title": "Requester-scoped Evidence definitions Version 1",
        "type": "object",
        "additionalProperties": false,
        "required": [
            "schema", "assuranceProfile", "audience", "issuedBy", "providedBy",
            "maximumHolderBoundBatchSize", "definitions"
        ],
        "properties": {
            "schema": {"const": "registry.evidence-definitions/v1"},
            "assuranceProfile": {"enum": ["local", "production", "evidence-grade"]},
            "audience": {"type": "string", "format": "uri", "maxLength": 512},
            "issuedBy": {"type": "string", "format": "uri", "maxLength": 512},
            "providedBy": {"type": "string", "format": "uri", "maxLength": 512},
            "issuerDisplay": {
                "type": "object", "additionalProperties": false,
                "required": ["label"],
                "properties": {
                    "label": {"$ref": "#/$defs/LocalizedText"},
                    "logo": {"$ref": "#/$defs/display-logo"}
                }
            },
            "maximumHolderBoundBatchSize": {
                "description": "The effective deployment ceiling for one holder-bound batch. A protocol adapter may advertise no larger batch than this value.",
                "type": "integer", "minimum": 1, "maximum": MAXIMUM_HOLDER_BOUND_BATCH_SIZE
            },
            "definitions": {
                "type": "array", "maxItems": 16384, "uniqueItems": true,
                "items": {"$ref": "#/$defs/definition"}
            }
        },
        "$defs": {
            "display-label": {
                "description": "Display text of 1 to 256 characters.",
                "type": "string", "minLength": 1, "maxLength": 256,
                "not": {"pattern": r"[\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff\ufdd0-\ufdef\ufffe\uffff]|🿾|🿿|𯿾|𯿿|𿿾|𿿿|񏿾|񏿿|񟿾|񟿿|񯿾|񯿿|񿿾|񿿿|򏿾|򏿿|򟿾|򟿿|򯿾|򯿿|򿿾|򿿿|󏿾|󏿿|󟿾|󟿿|󯿾|󯿿|󿿾|󿿿|􏿾|􏿿"}
            },
            "LocalizedText": {
                "description": "Plain text or translations keyed by language tags that are unique without regard to case.",
                "oneOf": [
                    {"$ref": "#/$defs/display-label"},
                    {
                        "type": "object", "minProperties": 1, "maxProperties": 32,
                        "propertyNames": {"type": "string", "pattern": "^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$", "maxLength": 35},
                        "additionalProperties": {"$ref": "#/$defs/display-label"}
                    }
                ]
            },
            "display-logo": {
                "type": "object", "additionalProperties": false,
                "required": ["uri"],
                "properties": {
                    "uri": {
                        "description": "Public HTTPS logo URL without user information. A query is allowed.",
                        "type": "string", "format": "uri", "maxLength": 2048,
                        "pattern": r"^[Hh][Tt][Tt][Pp][Ss]://[^/?#@\u005C\u0000-\u0020\u007F-\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]+([/?#][^\u005C\u0000-\u0020\u007F-\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]*)?$"
                    },
                    "altText": {"$ref": "#/$defs/LocalizedText"}
                }
            },
            "display-color": {"type": "string", "pattern": "^#[0-9A-Fa-f]{6}$"},
            "definition": {
                "type": "object", "additionalProperties": false,
                "required": [
                    "handle", "requirement", "configurationRevision", "kind", "evidenceType", "purpose",
                    "responseFormats", "referenceFrameworks", "subjects", "concepts"
                ],
                "properties": {
                    "handle": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,127}$"},
                    "label": {"$ref": "#/$defs/LocalizedText"},
                    "display": {
                        "type": "object", "additionalProperties": false,
                        "dependentRequired": {"backgroundColor": ["textColor"], "textColor": ["backgroundColor"]},
                        "properties": {
                            "order": {
                                "description": "Preferred output handles in display order. Remaining outputs follow in handle order.",
                                "type": "array", "maxItems": 16, "uniqueItems": true,
                                "items": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,127}$"}
                            },
                            "logo": {"$ref": "#/$defs/display-logo"},
                            "backgroundColor": {"$ref": "#/$defs/display-color"},
                            "textColor": {"$ref": "#/$defs/display-color"}
                        }
                    },
                    "requirement": {"type": "string", "format": "uri", "maxLength": 512},
                    "configurationRevision": {"type": "string", "pattern": "^sha256:[a-f0-9]{64}$"},
                    "kind": {"enum": ["criterion", "information-requirement", "constraint"]},
                    "subjectBindingMode": {
                        "description": "What the subject bindings in this requirement's assertions are derived under. The vocabulary is closed and carries no default: absence means audience-scoped, stated here so a relying party reading a definition without the key knows the requirement issues audience-scoped assertions and is not reading an omission it has to resolve elsewhere. A definition that does carry the key states the mode explicitly.",
                        "enum": ["audience-scoped", "holder-bound"]
                    },
                    "evidenceType": {"type": "string", "format": "uri", "maxLength": 512},
                    "purpose": {"type": "string", "pattern": "^[a-z][a-z0-9._:-]{0,127}$"},
                    "responseFormats": {
                        "type": "array", "minItems": 1, "maxItems": 4, "uniqueItems": true,
                        "items": {"enum": ["signed-jws", "unsigned-json", "sd-jwt-vc", "sd-jwt-vc-batch"]}
                    },
                    "referenceFrameworks": {
                        "type": "array", "minItems": 1, "maxItems": 16, "uniqueItems": true,
                        "items": {"type": "string", "format": "uri", "maxLength": 512}
                    },
                    "subjects": {
                        "type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": true,
                        "items": {"$ref": "#/$defs/subject"}
                    },
                    "concepts": {
                        "type": "array", "minItems": 1, "maxItems": 16, "uniqueItems": true,
                        "items": {"$ref": "#/$defs/concept"}
                    },
                    "channel": {
                        "description": "The acquisition channel of this entry's own subjects. Present only when the caller is entitled to a holder-presented channel of the definition, as the entry's own channel or as an alternative; absence means the source channel. A caller entitled to the source channel alone receives the entry a source-only definition produces, so the member never reveals that a holder-presented channel exists.",
                        "enum": ["source", "holder-presented"]
                    },
                    "alternatives": {
                        "description": "The request shapes of the other channels of this definition that the caller is entitled to. Absent when there are none. A channel the caller is not entitled to is never listed.",
                        "type": "array", "minItems": 1, "maxItems": 1, "uniqueItems": true,
                        "items": {"$ref": "#/$defs/alternative"}
                    }
                }
            },
            "alternative": {
                "type": "object", "additionalProperties": false,
                "required": ["channel", "responseFormats", "subjects"],
                "properties": {
                    "channel": {"enum": ["source", "holder-presented"]},
                    "responseFormats": {
                        "type": "array", "minItems": 1, "maxItems": 4, "uniqueItems": true,
                        "items": {"enum": ["signed-jws", "unsigned-json", "sd-jwt-vc", "sd-jwt-vc-batch"]}
                    },
                    "subjects": {
                        "type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": true,
                        "items": {"$ref": "#/$defs/subject"}
                    }
                }
            },
            "subject": {
                "type": "object", "additionalProperties": false,
                "required": ["role", "cardinality", "selector"],
                "properties": {
                    "role": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"},
                    "cardinality": {"const": "one"},
                    "selector": {"$ref": "#/$defs/selector"}
                }
            },
            "selector": {
                "type": "object", "additionalProperties": false,
                "required": ["profile", "valueOrigin", "maximumAggregateBytes", "fields"],
                "properties": {
                    "profile": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,127}$"},
                    "valueOrigin": {"enum": ["request", "authenticated-context", "authenticated-grant"]},
                    "maximumAggregateBytes": {
                        "description": "The most bytes this selector's values may take together. Each string, date, uuid or controlled-code value counts its UTF-8 bytes, an integer its decimal digits and any minus sign, a boolean 1.",
                        "type": "integer", "minimum": 1, "maximum": 8192
                    },
                    "fields": {
                        "type": "array", "minItems": 1, "maxItems": 16, "uniqueItems": true,
                        "items": {"$ref": "#/$defs/selector-field"}
                    }
                }
            },
            "selector-field": {
                "oneOf": [
                    {
                        "type": "object", "additionalProperties": false,
                        "required": ["type", "name", "minimumBytes", "maximumBytes"],
                        "properties": {
                            "type": {"const": "string"},
                            "name": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"},
                            "minimumBytes": {"type": "integer", "minimum": 1, "maximum": 8192},
                            "maximumBytes": {"type": "integer", "minimum": 1, "maximum": 8192}
                        }
                    },
                    {
                        "type": "object", "additionalProperties": false,
                        "required": ["type", "name"],
                        "properties": {
                            "type": {"const": "date"},
                            "name": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"}
                        }
                    },
                    {
                        "type": "object", "additionalProperties": false,
                        "required": ["type", "name"],
                        "properties": {
                            "type": {"const": "uuid"},
                            "name": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"}
                        }
                    },
                    {
                        "type": "object", "additionalProperties": false,
                        "required": ["type", "name", "minimum", "maximum"],
                        "properties": {
                            "type": {"const": "integer"},
                            "name": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"},
                            "minimum": {"type": "integer", "minimum": -9007199254740991_i64, "maximum": 9007199254740991_i64},
                            "maximum": {"type": "integer", "minimum": -9007199254740991_i64, "maximum": 9007199254740991_i64}
                        }
                    },
                    {
                        "type": "object", "additionalProperties": false,
                        "required": ["type", "name"],
                        "properties": {
                            "type": {"const": "boolean"},
                            "name": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"}
                        }
                    },
                    {
                        "type": "object", "additionalProperties": false,
                        "required": ["type", "name", "scheme", "version", "maximumBytes"],
                        "properties": {
                            "type": {"const": "controlled-code"},
                            "name": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"},
                            "scheme": {"type": "string", "format": "uri", "maxLength": 512},
                            "version": {"type": "string", "minLength": 1, "maxLength": 128},
                            "maximumBytes": {"type": "integer", "minimum": 1, "maximum": 8192}
                        }
                    }
                ]
            },
            "concept": {
                "type": "object", "additionalProperties": false,
                "required": ["handle", "concept", "required", "form"],
                "if": {"properties": {"form": {"properties": {"type": {"const": "structured"}}}}},
                "else": {"not": {"required": ["sdJwtVcClaim"]}},
                "properties": {
                    "handle": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,127}$"},
                    "label": {"$ref": "#/$defs/LocalizedText"},
                    "concept": {"type": "string", "format": "uri", "maxLength": 512},
                    "sdJwtVcClaim": {
                        "description": "Claim name replacing the concept URI for a projected structured value.",
                        "type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]{0,63}$"
                    },
                    "required": {"type": "boolean"},
                    "form": {
                        "oneOf": [
                            {"type": "object", "additionalProperties": false, "required": ["type"], "properties": {"type": {"const": "boolean"}}},
                            {"type": "object", "additionalProperties": false, "required": ["type"], "properties": {"type": {"const": "integer"}}},
                            {"type": "object", "additionalProperties": false, "required": ["type"], "properties": {"type": {"const": "string"}}},
                            {"type": "object", "additionalProperties": false, "required": ["type"], "properties": {"type": {"const": "date-bucket"}}},
                            {"type": "object", "additionalProperties": false, "required": ["type"], "properties": {"type": {"const": "time-bucket"}}},
                            {"type": "object", "additionalProperties": false, "required": ["type"], "properties": {"type": {"const": "entity-reference"}}},
                            {"type": "object", "additionalProperties": false, "required": ["type"], "properties": {"type": {"const": "structured"}}},
                            {
                                "type": "object", "additionalProperties": false,
                                "required": ["type", "items", "minimumItems", "maximumItems", "unique"],
                                "properties": {
                                    "type": {"const": "list"},
                                    "items": {"enum": ["string", "entity-reference"]},
                                    "minimumItems": {"type": "integer", "minimum": 1, "maximum": 64},
                                    "maximumItems": {"type": "integer", "minimum": 1, "maximum": 64},
                                    "unique": {"const": true}
                                }
                            }
                        ]
                    }
                }
            }
        },
        "$comment": "The authenticated response contains only complete request shapes that match exactly one configured authority path. It never exposes source plans, scripts, credentials, requester tags, authority-profile identifiers, selector values, codelist values, codelist paths, internal constraints, or unrelated definitions."
    })
}

fn jws_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": JWS_SCHEMA_ID,
        "title": "Evidence flattened JWS response Version 1",
        "type": "object",
        "additionalProperties": false,
        "required": ["protected", "payload", "signature"],
        "properties": {
            "protected": {"type": "string", "minLength": 1, "pattern": "^[A-Za-z0-9_-]+$"},
            "payload": {"type": "string", "minLength": 1, "pattern": "^[A-Za-z0-9_-]+$"},
            "signature": {"type": "string", "pattern": "^[A-Za-z0-9_-]{86}$"}
        },
        "$comment": "Flattened JWS JSON Serialization. The protected header has exactly alg=ES256, an RFC 7638 thumbprint kid, typ=evidence+jws, and cty=application/evidence+json. The payload is the base64url encoding without padding of exact UTF-8 Evidence JSON bytes."
    })
}

fn unsigned_envelope_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": UNSIGNED_ENVELOPE_SCHEMA_ID,
        "title": "Evidence unsigned response envelope Version 1",
        "type": "object",
        "additionalProperties": false,
        "required": ["schema", "type", "integrityProtection", "warning", "evidence"],
        "properties": {
            "schema": {"const": "registry.unsigned-evidence-envelope/v1"},
            "type": {"const": "UnsignedEvidenceEnvelope"},
            "integrityProtection": {"const": "none"},
            "warning": {"const": "not-cryptographically-verifiable"},
            "evidence": {"$ref": EVIDENCE_SCHEMA_ID}
        },
        "$comment": "Transport-authenticated convenience representation selected only by its exact vendor media type when the immutable bundle and the complete matched grant permit it. Once separated from its HTTPS exchange it provides no issuer-authenticity, integrity, non-repudiation, or later-verification property. The nested evidence is the same closed core object that would be JWS encoded. There is no protected, payload, or signature member, so the strict JWS verifier rejects this representation; tooling that parses it must return an explicitly unverified result."
    })
}

fn sd_jwt_vc_batch_envelope_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": SD_JWT_VC_BATCH_SCHEMA_ID,
        "title": "Evidence SD-JWT VC batch issuance envelope Version 1",
        "type": "object",
        "additionalProperties": false,
        "required": ["schema", "type", "credentials"],
        "properties": {
            "schema": {"const": SD_JWT_VC_BATCH_SCHEMA_V1},
            "type": {"const": "SdJwtVcBatchEnvelope"},
            "credentials": {
                "type": "array",
                "minItems": 1,
                "maxItems": MAXIMUM_HOLDER_BOUND_BATCH_SIZE,
                "items": {"type": "string", "minLength": 1}
            }
        },
        "$comment": "Issuance container selected only by its exact vendor media type, carrying one combined SD-JWT VC issuance serialization per presented holder key in the order the keys were presented. It is issuance-only: nothing consumes it at verification, and each member is verified individually as an ordinary holder-bound credential. Members share an issuance timestamp, purpose, requirement, Evidence Type, configuration revision, and disclosed values, so the container reduces deterministic key-based linkability without making its members unlinkable. A failure on any member releases nothing; there is no partial batch."
    })
}

fn problem_schema() -> Value {
    let mut schema = json!({
        "$schema": SCHEMA_DIALECT,
        "$id": PROBLEM_SCHEMA_ID,
        "title": "Evidence public problem Version 1",
        "type": "object",
        "additionalProperties": false,
        "required": ["type", "title", "status", "detail", "code", "traceId"],
        "properties": {
            "type": {"type": "string", "enum": ProblemCode::ALL.iter().map(|p| p.type_uri()).collect::<Vec<_>>()},
            "title": {"type": "string", "enum": ProblemCode::ALL.iter().map(|p| p.title()).collect::<Vec<_>>()},
            "status": {"type": "integer", "enum": [400, 401, 403, 404, 406, 409, 422, 429, 503]},
            "code": {"type": "string", "enum": ProblemCode::ALL.iter().map(|p| p.code()).collect::<Vec<_>>()},
            "detail": {"type": "string", "enum": ProblemCode::ALL.iter().map(|p| p.detail()).collect::<Vec<_>>()},
            "traceId": {"type": "string", "pattern": TRACE_ID_PATTERN},
            "failedCheck": {"type": "string", "description": "The check that refused the request, included only in development."}
        },
        "$comment": "Problem members are a closed safe shape. No request, authority, source, script, supported-value, subject-binding, candidate, or credential detail is returned."
    });
    schema["oneOf"] = Value::Array(
        ProblemCode::ALL
            .iter()
            .map(|problem| {
                let code = problem.code();
                let status = problem.status().as_u16();
                let failed_check = match (code, status) {
                    ("service.unavailable", 503) => json!({"const": "key-source-unavailable"}),
                    (_, 401 | 403 | 429) => json!({"type": "string"}),
                    _ => json!(false),
                };
                json!({"properties": {
                    "type": {"const": problem.type_uri()},
                    "title": {"const": problem.title()},
                    "status": {"const": status},
                    "detail": {"const": problem.detail()},
                    "code": {"const": code},
                    "failedCheck": failed_check
                }})
            })
            .collect(),
    );
    schema
}

fn jwks_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": JWKS_SCHEMA_ID,
        "title": "Evidence public JWKS Version 1",
        "type": "object",
        "additionalProperties": false,
        "required": ["keys"],
        "properties": {
            "keys": {
                "type": "array", "minItems": 1, "maxItems": 33, "uniqueItems": true,
                "items": {"$ref": "#/$defs/p256-public-jwk"}
            }
        },
        "$defs": {
            "p256-public-jwk": {
                "type": "object", "additionalProperties": false,
                "required": ["kty", "kid", "alg", "crv", "x", "y"],
                "properties": {
                    "kty": {"const": "EC"},
                    "kid": {"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"},
                    "alg": {"const": "ES256"},
                    "crv": {"const": "P-256"},
                    "x": {"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"},
                    "y": {"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"},
                    "x5c": {
                        "type": "array", "minItems": 1, "maxItems": 3,
                        "items": {"type": "string", "contentEncoding": "base64", "minLength": 1, "maxLength": 21848}
                    }
                }
            }
        },
        "$comment": "Only the governed active and published non-revoked P-256 keys are returned. Each kid is the key's RFC 7638 SHA-256 thumbprint. Discovery is not a trust anchor; verifiers pin the governed provider and JWKS location. Only the active key carries the optional x5c member, when the deployment configures a certificate chain; the chain does not change what a verifier pins."
    })
}

/// The public-check request body. The hand-written contract
/// `products/evidence/contracts/public-check-request.schema.yaml` is this
/// exact value.
pub(crate) fn public_check_request_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": PUBLIC_CHECK_REQUEST_SCHEMA_ID,
        "title": "Evidence public check request Version 1 alpha 1",
        "description": "The body of POST /v1/public-check, sent as exactly application/json: one printed document number and the check code printed beside it. The contract is experimental. A body that fails this schema is refused before the Source is read and writes no audit record.",
        "type": "object",
        "additionalProperties": false,
        "required": ["documentNumber", "checkCode"],
        "properties": {
            "documentNumber": {
                "description": "The printed document number. The selector profile of the activated subject bounds it further; a value outside that profile is refused as an invalid selector before the Source is read.",
                "type": "string",
                "minLength": 1
            },
            "checkCode": {
                "description": "The printed check code, 24 RFC 4648 base32 characters. ASCII letters are uppercased before comparison and nothing is stripped, so a value with spaces, hyphens, or padding is refused.",
                "type": "string",
                "pattern": "^[A-Za-z2-7]{24}$"
            }
        }
    })
}

/// The public-check answer body. The hand-written contract
/// `products/evidence/contracts/public-check-answer.schema.yaml` is this
/// exact value.
pub(crate) fn public_check_answer_schema() -> Value {
    json!({
        "$schema": SCHEMA_DIALECT,
        "$id": PUBLIC_CHECK_ANSWER_SCHEMA_ID,
        "title": "Evidence public check answer Version 1 alpha 1",
        "description": "The 200 body of POST /v1/public-check when the presented document number and check code match exactly one record. It carries only the status and the printed fields the active authority activated for the check, never another output of the definition. It is not an Evidence response format and is never signed. The contract is experimental.",
        "type": "object",
        "additionalProperties": false,
        "required": ["schema", "status", "fields", "observedAt"],
        "properties": {
            "schema": {"const": PUBLIC_CHECK_ANSWER_SCHEMA},
            "status": {
                "description": "The value of the activated status output.",
                "type": "string",
                "enum": crate::public_check::PUBLIC_CHECK_STATUSES
            },
            "fields": {
                "description": "The members of the activated printed-fields output, a reviewed structured value.",
                "type": "object"
            },
            "observedAt": {
                "description": "The time Evidence evaluated this check, in UTC truncated to the second.",
                "type": "string",
                "format": "date-time",
                "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
            }
        }
    })
}

fn insert_schema_family(
    components: &mut serde_json::Map<String, Value>,
    root_name: &str,
    schema: &Value,
    definition_names: &[(&str, &str)],
) {
    let mut root = schema.clone();
    let definitions = root
        .as_object_mut()
        .and_then(|object| object.remove("$defs"))
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    rewrite_openapi_schema(&mut root, definition_names);
    components.insert(root_name.to_string(), root);

    for (definition_name, component_name) in definition_names {
        let mut definition = definitions
            .get(*definition_name)
            .unwrap_or_else(|| panic!("missing generated schema definition {definition_name}"))
            .clone();
        rewrite_openapi_schema(&mut definition, definition_names);
        components.insert((*component_name).to_string(), definition);
    }
}

fn rewrite_openapi_schema(value: &mut Value, definition_names: &[(&str, &str)]) {
    match value {
        Value::Array(values) => {
            for value in values {
                rewrite_openapi_schema(value, definition_names);
            }
        }
        Value::Object(object) => {
            object.remove("$schema");
            object.remove("$id");
            object.remove("$comment");

            if let Some(reference) = object
                .get("$ref")
                .and_then(Value::as_str)
                .map(str::to_string)
            {
                if let Some(definition_name) = reference.strip_prefix("#/$defs/") {
                    let component_name = definition_names
                        .iter()
                        .find_map(|(definition, component)| {
                            (*definition == definition_name).then_some(*component)
                        })
                        .unwrap_or_else(|| {
                            panic!("unmapped generated schema definition {definition_name}")
                        });
                    object.insert(
                        "$ref".to_string(),
                        Value::String(format!("#/components/schemas/{component_name}")),
                    );
                }
            }

            if let Some(constant) = object.remove("const") {
                let schema_type = match &constant {
                    Value::String(_) => Some("string"),
                    Value::Bool(_) => Some("boolean"),
                    Value::Number(number) if number.is_i64() || number.is_u64() => Some("integer"),
                    Value::Number(_) => Some("number"),
                    Value::Array(_) => Some("array"),
                    Value::Object(_) => Some("object"),
                    Value::Null => None,
                };
                if let Some(schema_type) = schema_type {
                    object
                        .entry("type".to_string())
                        .or_insert_with(|| Value::String(schema_type.to_string()));
                }
                object.insert("enum".to_string(), Value::Array(vec![constant]));
            }
            if !object.contains_key("type") {
                let enum_type = object
                    .get("enum")
                    .and_then(Value::as_array)
                    .and_then(|values| values.first())
                    .and_then(|value| match value {
                        Value::String(_) => Some("string"),
                        Value::Bool(_) => Some("boolean"),
                        Value::Number(number) if number.is_i64() || number.is_u64() => {
                            Some("integer")
                        }
                        Value::Number(_) => Some("number"),
                        _ => None,
                    });
                if let Some(enum_type) = enum_type {
                    object.insert("type".to_string(), Value::String(enum_type.to_string()));
                }
            }

            for value in object.values_mut() {
                rewrite_openapi_schema(value, definition_names);
            }
        }
        _ => {}
    }
}

fn problem_content(codes: &[&str]) -> Value {
    let variants = codes
        .iter()
        .map(|code| {
            let problem = ProblemCode::ALL
                .iter()
                .find(|problem| problem.code() == *code)
                .unwrap_or_else(|| panic!("unknown public problem code {code}"));
            json!({
                "allOf": [
                    {"$ref": "#/components/schemas/Problem"},
                    {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string", "enum": [problem.type_uri()]},
                            "title": {"type": "string", "enum": [problem.title()]},
                            "status": {"type": "integer", "enum": [problem.status().as_u16()]},
                            "detail": {"type": "string", "enum": [problem.detail()]},
                            "code": {"type": "string", "enum": [code]}
                        }
                    }
                ]
            })
        })
        .collect::<Vec<_>>();
    let schema = if variants.len() == 1 {
        variants.into_iter().next().expect("one problem variant")
    } else {
        json!({"oneOf": variants})
    };
    json!({"application/problem+json": {"schema": schema}})
}

fn response_headers(extra: Option<(&str, Value)>) -> Value {
    let mut headers = serde_json::Map::new();
    headers.insert(
        "Cache-Control".to_string(),
        json!({
            "description": "Evidence responses are never cacheable.",
            "schema": {"type": "string", "enum": ["no-store"]}
        }),
    );
    headers.insert(
        "traceparent".to_string(),
        json!({
            "description": "Effective W3C trace context. One valid inbound traceparent is retained; missing, invalid, or duplicate values are replaced and tracestate is never reflected.",
            "schema": {"type": "string", "pattern": TRACEPARENT_PATTERN}
        }),
    );
    if let Some((name, header)) = extra {
        headers.insert(name.to_string(), header);
    }
    Value::Object(headers)
}

/// Headers for every `/v1/evidence` response, which varies on `Accept`.
fn evidence_response_headers(extra: Option<(&str, Value)>) -> Value {
    let mut headers = response_headers(extra);
    headers
        .as_object_mut()
        .expect("response headers are an object")
        .insert(
            "Vary".to_string(),
            json!({
                "description": "The response format is negotiated through the exact Accept matrix.",
                "schema": {"type": "string", "enum": ["Accept"]}
            }),
        );
    headers
}

/// Headers for every `/v1/public-check` response. Any origin may read the
/// response, the route never permits credentials, and its trace is always
/// one the service mints.
fn public_check_response_headers() -> Value {
    let mut headers = response_headers(Some((
        "Access-Control-Allow-Origin",
        json!({
            "description": "Any origin may read the response. The route never permits credentials.",
            "schema": {"type": "string", "enum": ["*"]}
        }),
    )));
    headers
        .as_object_mut()
        .expect("response headers are an object")
        .insert(
            "traceparent".to_string(),
            json!({
                "description": "W3C trace context the service mints for this request. An inbound traceparent is never read, and tracestate is never reflected.",
                "schema": {"type": "string", "pattern": TRACEPARENT_PATTERN}
            }),
        );
    headers
}

/// Headers of the public-check CORS preflight.
fn public_check_preflight_headers() -> Value {
    let mut headers = public_check_response_headers();
    let object = headers
        .as_object_mut()
        .expect("response headers are an object");
    for (name, value) in [
        ("Access-Control-Allow-Methods", "POST"),
        (
            "Access-Control-Allow-Headers",
            "content-type,registry-client",
        ),
        ("Access-Control-Max-Age", "600"),
    ] {
        object.insert(
            name.to_string(),
            json!({"schema": {"type": "string", "enum": [value]}}),
        );
    }
    headers
}

fn public_metadata_response_headers() -> Value {
    let mut headers = response_headers(None);
    let headers = headers
        .as_object_mut()
        .expect("response headers are an object");
    headers.insert(
        "Cache-Control".to_string(),
        json!({
            "description": "Public metadata may be cached for at most ten minutes.",
            "schema": {"type": "string", "enum": ["public, max-age=600"]}
        }),
    );
    headers.insert(
        "ETag".to_string(),
        json!({
            "description": "Strong SHA-256 entity tag over the exact response bytes.",
            "schema": {"type": "string", "pattern": "^\"[a-f0-9]{64}\"$"}
        }),
    );
    Value::Object(headers.clone())
}

fn status_list_response_headers() -> Value {
    let mut headers = response_headers(None);
    headers
        .as_object_mut()
        .expect("response headers are an object")
        .insert(
            "Cache-Control".to_string(),
            json!({
                "description": "Public, for no longer than the list's ttl and no longer than the token has left.",
                "schema": {"type": "string", "pattern": "^public, max-age=[0-9]+$"}
            }),
        );
    headers
}

fn conditional_metadata_parameter() -> Value {
    json!({
        "name": "If-None-Match",
        "in": "header",
        "required": false,
        "description": "The exact strong entity tag from a prior response.",
        "schema": {"type": "string", "pattern": "^\"[a-f0-9]{64}\"$"}
    })
}

#[allow(clippy::too_many_arguments)]
fn openapi_document(
    request: &Value,
    request_batch: &Value,
    request_batch_response: &Value,
    evidence: &Value,
    definitions: &Value,
    jws: &Value,
    unsigned: &Value,
    batch: &Value,
    problem: &Value,
    jwks: &Value,
) -> Value {
    let mut schemas = serde_json::Map::new();
    insert_schema_family(
        &mut schemas,
        "EvidenceRequest",
        request,
        &[
            ("subject", "EvidenceRequestSubject"),
            ("selector", "EvidenceRequestSelector"),
            ("scalar-selector-value", "SelectorValue"),
            ("holder-key", "HolderPublicKey"),
        ],
    );
    insert_schema_family(
        &mut schemas,
        "EvidenceRequestBatch",
        request_batch,
        &[
            ("item", "EvidenceRequestBatchItem"),
            ("subject", "EvidenceRequestBatchSubject"),
            ("selector", "EvidenceRequestBatchSelector"),
            ("scalar-selector-value", "EvidenceRequestBatchSelectorValue"),
        ],
    );
    insert_schema_family(
        &mut schemas,
        "EvidenceRequestBatchResponse",
        request_batch_response,
        &[
            ("evidence-result", "EvidenceRequestBatchEvidenceResult"),
            (
                "unavailable-result",
                "EvidenceRequestBatchUnavailableResult",
            ),
            ("flattened-jws", "FlattenedJws"),
        ],
    );
    insert_schema_family(
        &mut schemas,
        "Evidence",
        evidence,
        &[
            ("presented-credential", "PresentedCredential"),
            ("subject-binding", "SubjectBinding"),
            ("supported-value", "SupportedValue"),
            ("value", "PublicValue"),
            ("bucket", "BucketValue"),
            ("entity-reference", "EntityReferenceValue"),
            ("structured", "StructuredValue"),
        ],
    );
    insert_schema_family(
        &mut schemas,
        "EvidenceDefinitions",
        definitions,
        &[
            ("display-label", "DisplayLabel"),
            ("LocalizedText", "LocalizedText"),
            ("display-logo", "DisplayLogo"),
            ("display-color", "DisplayColor"),
            ("definition", "EvidenceDefinition"),
            ("alternative", "EvidenceDefinitionAlternative"),
            ("subject", "EvidenceDefinitionSubject"),
            ("selector", "EvidenceDefinitionSelector"),
            ("selector-field", "EvidenceSelectorField"),
            ("concept", "EvidenceDefinitionConcept"),
        ],
    );
    insert_schema_family(&mut schemas, "FlattenedJws", jws, &[]);
    insert_schema_family(&mut schemas, "UnsignedEvidenceEnvelope", unsigned, &[]);
    if let Some(reference) = schemas
        .get_mut("UnsignedEvidenceEnvelope")
        .and_then(Value::as_object_mut)
        .and_then(|schema| schema.get_mut("properties"))
        .and_then(Value::as_object_mut)
        .and_then(|properties| properties.get_mut("evidence"))
        .and_then(Value::as_object_mut)
    {
        reference.insert(
            "$ref".to_string(),
            Value::String("#/components/schemas/Evidence".to_string()),
        );
    }
    if let Some(reference) = schemas
        .get_mut("SdJwtVcBatchEnvelope")
        .and_then(Value::as_object_mut)
        .and_then(|schema| schema.get_mut("properties"))
        .and_then(Value::as_object_mut)
        .and_then(|properties| properties.get_mut("credentials"))
        .and_then(Value::as_object_mut)
        .and_then(|credentials| credentials.get_mut("items"))
        .and_then(Value::as_object_mut)
    {
        reference.clear();
        reference.insert(
            "$ref".to_string(),
            Value::String("#/components/schemas/SdJwtVcCredential".to_string()),
        );
    }
    if let Some(properties) = schemas
        .get_mut("FlattenedJws")
        .and_then(Value::as_object_mut)
        .and_then(|schema| schema.get_mut("properties"))
        .and_then(Value::as_object_mut)
    {
        properties["protected"]["x-decoded-schema"] =
            json!({"$ref": "#/components/schemas/EvidenceProtectedHeader"});
        properties["payload"]["x-decoded-schema"] =
            json!({"$ref": "#/components/schemas/Evidence"});
    }
    schemas.insert(
        "EvidenceProtectedHeader".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["alg", "kid", "typ", "cty"],
            "properties": {
                "alg": {"type": "string", "enum": ["ES256"]},
                "kid": {"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"},
                "typ": {"type": "string", "enum": ["evidence+jws"]},
                "cty": {"type": "string", "enum": ["application/evidence+json"]}
            }
        }),
    );
    insert_schema_family(&mut schemas, "SdJwtVcBatchEnvelope", batch, &[]);
    insert_schema_family(&mut schemas, "Problem", problem, &[]);
    insert_schema_family(
        &mut schemas,
        "JwksDocument",
        jwks,
        &[("p256-public-jwk", "P256PublicJwk")],
    );
    insert_schema_family(
        &mut schemas,
        "PublicCheckRequest",
        &public_check_request_schema(),
        &[],
    );
    insert_schema_family(
        &mut schemas,
        "PublicCheckAnswer",
        &public_check_answer_schema(),
        &[],
    );
    schemas.insert(
        "SdJwtVcCredential".to_string(),
        json!({
            "type": "string",
            "description": "Compact SD-JWT VC: the issuer-signed JWT, then the root-value and configured structured-field disclosures, then a trailing tilde marking an absent key-binding JWT. The issuer never appends a key-binding JWT.",
            "pattern": "^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+(~[A-Za-z0-9_-]+)*~$"
        }),
    );
    schemas.insert(
        "JwtVcIssuerMetadata".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["issuer", "jwks_uri"],
            "properties": {
                "issuer": {"type": "string", "maxLength": 512},
                "jwks_uri": {"type": "string", "format": "uri", "maxLength": 1024}
            }
        }),
    );
    schemas.insert(
        "ProtectedResourceMetadata".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["resource", "authorization_servers", "jwks_uri", "bearer_methods_supported"],
            "properties": {
                "resource": {"type": "string", "format": "uri", "maxLength": 512},
                "authorization_servers": {
                    "type": "array", "minItems": 1, "maxItems": 1, "uniqueItems": true,
                    "items": {"type": "string", "format": "uri", "maxLength": 512}
                },
                "jwks_uri": {"type": "string", "format": "uri", "maxLength": 1024},
                "bearer_methods_supported": {
                    "type": "array", "minItems": 1, "maxItems": 1, "uniqueItems": true,
                    "items": {"const": "header"}
                }
            }
        }),
    );
    schemas.insert(
        "HealthStatus".to_string(),
        json!({
            "type": "object", "additionalProperties": false,
            "required": ["status"],
            "properties": {"status": {"type": "string", "enum": ["ok"]}}
        }),
    );
    schemas.insert(
        "ReadyStatus".to_string(),
        json!({
            "type": "object", "additionalProperties": false,
            "required": ["status", "posture", "developmentSettings"],
            "properties": {
                "status": {"type": "string", "enum": ["ready"]},
                "posture": {"type": "string", "enum": ["development", "production"]},
                "developmentSettings": {"type": "array", "items": {
                    "type": "object", "additionalProperties": false, "required": ["code"],
                    "properties": {"code": {"type": "string"}, "pointer": {"type": "string"}}
                }},
                "credentialStatus": {
                    "type": "string",
                    "enum": ["current", "stale"],
                    "description": "Present only when credential status is configured. `stale` once the staleness bound has passed since the oldest last successful source observation; no status list is signed again until a newer observation is recorded."
                }
            }
        }),
    );
    insert_operator_schemas(&mut schemas);

    let mut document = json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Registry Evidence API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Minimum-disclosure signed assertion service, Version 1."
        },
        "paths": {
            "/v1/evidence": {
                "post": {
                    "operationId": "createEvidence",
                    "summary": "Produce evidence for one authorized fixed requirement",
                    "description": "Missing Accept, */*, and the exact application/jose+json media type select the default signed flattened JWS. Only the exact application/vnd.registrystack.evidence-unsigned+json media type selects the unsigned envelope, only the exact application/dc+sd-jwt media type selects the SD-JWT VC serialization of the same assertion, and only the exact application/vnd.registrystack.evidence.batch+json media type selects the holder-bound batch issuance envelope carrying one credential per presented holder key; each is released only when the immutable bundle, the complete matched authority grant, and the requirement's subject binding mode all permit it. Duplicate, combined, parameterized, weighted, or unknown negotiation returns 406 before source access.",
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "required": true,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/EvidenceRequest"}}}
                    },
                    "responses": {
                        "200": {
                            "description": "Signed Evidence as flattened JWS JSON Serialization by default, or the explicitly authorized SD-JWT VC serialization, holder-bound batch issuance envelope, or self-identifying unsigned envelope",
                            "headers": evidence_response_headers(None),
                            "content": {
                                "application/jose+json": {"schema": {"$ref": "#/components/schemas/FlattenedJws"}},
                                "application/dc+sd-jwt": {"schema": {"$ref": "#/components/schemas/SdJwtVcCredential"}},
                                EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/SdJwtVcBatchEnvelope"}},
                                "application/vnd.registrystack.evidence-unsigned+json": {"schema": {"$ref": "#/components/schemas/UnsignedEvidenceEnvelope"}}
                            }
                        },
                        "400": {
                            "description": "Malformed request, request nonce outside its canonical form, invalid selector, or invalid call context",
                            "headers": evidence_response_headers(None),
                            "content": problem_content(&["evidence.invalid-request", "request.nonce-invalid", "request.selector-invalid", "call-context.invalid"])
                        },
                        "401": {
                            "description": "Authentication failed",
                            "headers": evidence_response_headers(Some(("WWW-Authenticate", authentication_challenge_header()))),
                            "content": problem_content(&["auth.invalid-credential", "platform.task-grant.development-assertion"])
                        },
                        "403": {
                            "description": "Acting for a party is unsupported, or the request is not authorized, including a recognized response format the bundle or matched grant does not permit",
                            "headers": evidence_response_headers(None),
                            "content": problem_content(&["evidence.denied", "acting-for.unsupported"])
                        },
                        "406": {
                            "description": "Media negotiation is outside the closed Accept matrix",
                            "headers": evidence_response_headers(None),
                            "content": problem_content(&["format.unsupported"])
                        },
                        "422": {
                            "description": "Evidence could not be produced",
                            "headers": evidence_response_headers(None),
                            "content": problem_content(&["evidence.unavailable"])
                        },
                        "429": {
                            "description": "Request rate exceeded",
                            "headers": evidence_response_headers(Some(("Retry-After", json!({
                                "schema": {"type": "string", "enum": ["1"]}
                            })))),
                            "content": problem_content(&["evidence.rate-limited"])
                        },
                        "503": {
                            "description": "Dependency or service temporarily unavailable",
                            "headers": evidence_response_headers(None),
                            "content": problem_content(&["source.unavailable", "service.unavailable"])
                        },
                    }
                }
            },
            "/v1/evidence/batch": {
                "post": {
                    "operationId": "createEvidenceRequestBatch",
                    "summary": "Produce ordered evidence outcomes for several subjects",
                    "description": "The exact application/vnd.registrystack.evidence.request-batch+json Accept value selects this signed-JWS-only operation. The request carries one common requirement and purpose and between one and sixteen ordered subject items. The authenticated token supplies the common audience. Every item is validated and authorized before source access, and rate admission costs the complete item count atomically. Singular unavailable outcomes appear positionally inside a 200 response. Any other failure aborts the complete request. The serialized response is limited to 1048576 bytes and is released only after one durable terminal audit event.",
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "required": true,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/EvidenceRequestBatch"}}}
                    },
                    "responses": {
                        "200": {
                            "description": "One ordered signed-evidence or evidence-not-available result per request item",
                            "headers": evidence_response_headers(None),
                            "content": {
                                EVIDENCE_REQUEST_BATCH_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/EvidenceRequestBatchResponse"}}
                            }
                        },
                        "400": {
                            "description": "Malformed batch request, a request nonce outside its canonical form or repeated across items, invalid selector, or invalid call context",
                            "headers": evidence_response_headers(None),
                            "content": problem_content(&["evidence.invalid-request", "request.nonce-invalid", "request.selector-invalid", "call-context.invalid"])
                        },
                        "401": {
                            "description": "Authentication failed",
                            "headers": evidence_response_headers(Some(("WWW-Authenticate", authentication_challenge_header()))),
                            "content": problem_content(&["auth.invalid-credential", "platform.task-grant.development-assertion"])
                        },
                        "403": {
                            "description": "Acting for a party is unsupported, or at least one batch item is not authorized for signed audience-scoped evidence",
                            "headers": evidence_response_headers(None),
                            "content": problem_content(&["evidence.denied", "acting-for.unsupported"])
                        },
                        "406": {
                            "description": "The exact request-batch response media type was not selected",
                            "headers": evidence_response_headers(None),
                            "content": problem_content(&["format.unsupported"])
                        },
                        "429": {
                            "description": "Atomic item-count rate admission was refused",
                            "headers": evidence_response_headers(Some(("Retry-After", json!({
                                "schema": {"type": "string", "enum": ["1"]}
                            })))),
                            "content": problem_content(&["evidence.rate-limited"])
                        },
                        "503": {
                            "description": "A dependency, protocol, signing, serialization, or audit failure aborted the complete request",
                            "headers": evidence_response_headers(None),
                            "content": problem_content(&["source.unavailable", "service.unavailable"])
                        }
                    }
                }
            },
            "/v1/evidence-definitions": {
                "get": {
                    "operationId": "listEvidenceDefinitions",
                    "summary": "List the complete Evidence request shapes available to the authenticated caller",
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {
                            "description": "Requester-scoped Evidence definitions",
                            "headers": response_headers(None),
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/EvidenceDefinitions"}}}
                        },
                        "400": {
                            "description": "Malformed discovery request or invalid call context",
                            "headers": response_headers(None),
                            "content": problem_content(&["evidence.invalid-request", "call-context.invalid"])
                        },
                        "401": {
                            "description": "Authentication failed",
                            "headers": response_headers(Some(("WWW-Authenticate", authentication_challenge_header()))),
                            "content": problem_content(&["auth.invalid-credential", "platform.task-grant.development-assertion"])
                        },
                        "403": {
                            "description": "Acting for a party is unsupported, or the caller is not permitted",
                            "headers": response_headers(None),
                            "content": problem_content(&["evidence.denied", "acting-for.unsupported"])
                        },
                        "429": {
                            "description": "Request rate exceeded",
                            "headers": response_headers(Some(("Retry-After", json!({
                                "schema": {"type": "string", "enum": ["1"]}
                            })))),
                            "content": problem_content(&["evidence.rate-limited"])
                        },
                        "503": {
                            "description": "Service temporarily unavailable",
                            "headers": response_headers(None),
                            "content": problem_content(&["service.unavailable"])
                        }
                    }
                }
            },
            PUBLIC_CHECK_ROUTE: {
                "post": {
                    "operationId": "checkDocument",
                    "summary": "Check one printed document number and check code",
                    "description": "Experimental, Version 1 alpha 1. The route takes no credential and reads registry data. It is served only when the active target authority activates a public check; otherwise every method on this path answers 404 exactly like an unknown route. The request carries one printed document number and one check code, and the service reads only the Content-Type header and the body. Evidence reads the record through the activated definition with its own Source credentials, compares the stored code in constant time, and answers with the activated status and printed fields only. Every miss, including an unknown number, an ambiguous or unresolved lookup, a missing fact, and a wrong code, answers one identical 404. The answer is not an Evidence response format and is never signed. The service applies no rate admission to this route; a deployment limits its rate at the proxy. Any origin may read every response, and the route never permits credentials.",
                    "security": [],
                    "requestBody": {
                        "required": true,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/PublicCheckRequest"}}}
                    },
                    "responses": {
                        "200": {
                            "description": "The presented document number and check code match exactly one record",
                            "headers": public_check_response_headers(),
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/PublicCheckAnswer"}}}
                        },
                        "400": {
                            "description": "Wrong content type, malformed or oversized body, malformed check code, or a document number outside the activated selector profile",
                            "headers": public_check_response_headers(),
                            "content": problem_content(&["evidence.invalid-request", "request.selector-invalid"])
                        },
                        "404": {
                            "description": "No record matches the presented pair. Every miss is one identical response. Without an activated public check the path is not served and answers as an unknown route instead.",
                            "headers": public_check_response_headers(),
                            "content": problem_content(&["resource.not-found"])
                        },
                        "503": {
                            "description": "Admission, Source, evaluation, serialization, or audit failure; nothing is released",
                            "headers": public_check_response_headers(),
                            "content": problem_content(&["source.unavailable", "service.unavailable"])
                        }
                    }
                },
                "options": {
                    "operationId": "preflightDocumentCheck",
                    "summary": "Answer the CORS preflight of the public check",
                    "description": "Served only with the activated route. Every OPTIONS request is answered without reading the body, the Source, or the audit.",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "A cross-origin POST with a JSON body is permitted, without credentials",
                            "headers": public_check_preflight_headers()
                        }
                    }
                }
            },
            "/health": {
                "get": {
                    "operationId": "getHealth",
                    "summary": "Report process liveness without dependency access",
                    "responses": {"200": {
                        "description": "Process is live",
                        "headers": response_headers(None),
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/HealthStatus"}}}
                    }}
                }
            },
            "/ready": {
                "get": {
                    "operationId": "getReadiness",
                    "summary": "Report fail-closed runtime readiness",
                    "responses": {
                        "200": {
                            "description": "Runtime is ready",
                            "headers": response_headers(None),
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ReadyStatus"}}}
                        },
                        "503": {
                            "description": "Runtime is not ready",
                            "headers": response_headers(None),
                            "content": problem_content(&["service.unavailable"])
                        }
                    }
                }
            },
            "/openapi.json": {
                "get": {
                    "operationId": "getOpenApi",
                    "summary": "Fetch this OpenAPI document",
                    "description": "The generated public contract for this service. This route is intentionally unauthenticated: the served bytes are the released generated artifact and describe no deployment, definition, or authority.",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "The generated Version 1 OpenAPI document",
                            "headers": response_headers(None),
                            "content": {"application/json": {"schema": {"type": "object"}}}
                        },
                        "503": {
                            "description": "The document could not be produced",
                            "headers": response_headers(None),
                            "content": problem_content(&["service.unavailable"])
                        }
                    }
                }
            },
            "/catalog.jsonld": {
                "get": {
                    "operationId": "getProviderDiscoveryDescription",
                    "summary": "Fetch the provider-published Registry Discovery description",
                    "description": "A deterministic closed projection of governed public Evidence service facts. This route is intentionally unauthenticated and performs no source access, assertion evaluation, signing, or Evidence audit write.",
                    "security": [],
                    "responses": {
                        "200": {
                            "description": "The provider-published Registry Discovery description",
                            "headers": response_headers(None),
                            "content": {registry_discovery_profile::MEDIA_TYPE: {"schema": {"type": "object"}}}
                        },
                        "404": {
                            "description": "This bundle does not publish a description",
                            "headers": response_headers(None)
                        }
                    }
                }
            },
            "/.well-known/evidence/jwks.json": {
                "get": {
                    "operationId": "getEvidenceJwks",
                    "summary": "Publish the active and retained public verification keys",
                    "parameters": [conditional_metadata_parameter()],
                    "responses": {
                        "200": {
                            "description": "Evidence public verification keys",
                            "headers": public_metadata_response_headers(),
                            "content": {"application/jwk-set+json": {"schema": {"$ref": "#/components/schemas/JwksDocument"}}}
                        },
                        "304": {"description": "The public key set is unchanged", "headers": public_metadata_response_headers()}
                    }
                }
            },
            "/.well-known/jwt-vc-issuer": {
                "get": {
                    "operationId": "getJwtVcIssuerMetadata",
                    "summary": "Publish JWT VC Issuer Metadata for the SD-JWT VC response format",
                    "description": "Discovery is not a trust anchor. The document republishes the same public keys under the provider identity the assertion names, and resolution is meaningful only when that identity is the HTTPS origin of the deployment.",
                    "parameters": [conditional_metadata_parameter()],
                    "responses": {
                        "200": {
                            "description": "Provider identity and public verification keys",
                            "headers": public_metadata_response_headers(),
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/JwtVcIssuerMetadata"}}}
                        },
                        "304": {"description": "The issuer metadata is unchanged", "headers": public_metadata_response_headers()}
                    }
                }
            },
            "/status/v1/lists/{list_id}": {
                "get": {
                    "operationId": "getStatusList",
                    "summary": "Fetch one signed status list",
                    "description": "Present only when credential status is configured. The Status List Token (draft-ietf-oauth-status-list-22, JWT form) for one list, signed with the credential signing key. The route is public, takes no credential, follows no redirect, and has its own rate limit. It serves only the published list: there is no lookup by credential, index, subject or holder key. A request with a query string is answered 501, and every method other than GET 405.",
                    "security": [],
                    "parameters": [{
                        "name": "list_id",
                        "in": "path",
                        "required": true,
                        "description": "The list identifier: 22 base64url characters.",
                        "schema": {"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
                    }],
                    "responses": {
                        "200": {
                            "description": "The current Status List Token",
                            "headers": status_list_response_headers(),
                            "content": {"application/statuslist+jwt": {"schema": {"type": "string"}}}
                        },
                        "404": {
                            "description": "No such list",
                            "headers": response_headers(None),
                            "content": problem_content(&["resource.not-found"])
                        },
                        "405": {"description": "The method is not GET", "headers": response_headers(None)},
                        "429": {
                            "description": "The route's rate limit is spent",
                            "headers": response_headers(Some(("Retry-After", json!({
                                "schema": {"type": "string", "enum": ["1"]}
                            })))),
                            "content": problem_content(&["evidence.rate-limited"])
                        },
                        "501": {"description": "The request carries a query string", "headers": response_headers(None)},
                        "503": {
                            "description": "The list has no token valid now",
                            "headers": response_headers(None),
                            "content": problem_content(&["service.unavailable"])
                        }
                    }
                }
            },
            "/status/v1/source-changes": {
                "post": {
                    "operationId": "receiveStatusSourceChange",
                    "summary": "Receive one signed source record change for credential status",
                    "description": "Present only when the runtime configuration lists a credential status hook source. The body is one Standard Webhooks delivery of a record change, signed with that publisher's key, inside the delivery freshness window, and naming that publisher as its source. The route takes no bearer token: the delivery signature is its authentication. Only a record subject is read; any other subject is refused. A requirement whose credentialStatus.sourceChanges names the publisher and the record type maps the record's projected values to its subject and the record's status value to suspended or revoked; a tombstone suspends. No delivery reinstates a credential. A change that maps to nothing, names an unmapped or missing value, or carries a revision not newer than the last one observed changes nothing and is still answered 204, so the publisher does not retry it.",
                    "security": [],
                    "parameters": [
                        {
                            "name": "webhook-id",
                            "in": "header",
                            "required": true,
                            "description": "The delivery's event identifier; it equals the envelope id.",
                            "schema": {"type": "string"}
                        },
                        {
                            "name": "webhook-timestamp",
                            "in": "header",
                            "required": true,
                            "description": "Unix seconds when the delivery was signed.",
                            "schema": {"type": "string", "pattern": "^[0-9]+$"}
                        },
                        {
                            "name": "webhook-signature",
                            "in": "header",
                            "required": true,
                            "description": "Space-separated v1 HMAC-SHA256 signatures over the id, the timestamp and the exact body.",
                            "schema": {"type": "string"}
                        }
                    ],
                    "requestBody": {
                        "required": true,
                        "description": "The canonical hook envelope: id, type, source, time, subject, dataschema, data and causation. The data of a record change carries recordType, revision, trigger (created, patched or tombstoned), packageRevision and values.",
                        "content": {"application/json": {"schema": {"type": "object"}}}
                    },
                    "responses": {
                        "204": {"description": "Applied, unchanged, or changing nothing", "headers": response_headers(None)},
                        "400": {
                            "description": "The delivery verified but is not a record change this route reads, or its envelope is invalid",
                            "headers": response_headers(None),
                            "content": problem_content(&["evidence.invalid-request"])
                        },
                        "401": {
                            "description": "The delivery's signature, freshness or publisher binding failed. The answer carries no WWW-Authenticate challenge: the sender authenticates by signature, not by a bearer token.",
                            "headers": response_headers(None),
                            "content": problem_content(&["auth.invalid-credential"])
                        },
                        "405": {"description": "The method is not POST", "headers": response_headers(None)},
                        "503": {
                            "description": "The status ledger or the audit could not take the change; the publisher retries",
                            "headers": response_headers(None),
                            "content": problem_content(&["service.unavailable"])
                        }
                    }
                }
            },
            "/.well-known/oauth-protected-resource": {
                "get": {
                    "operationId": "getProtectedResourceMetadata",
                    "summary": "Publish OAuth protected-resource metadata",
                    "description": "RFC 9728 metadata binds this exact Evidence resource origin to one authorization-server issuer, the Evidence response JWKS, and header-only bearer transport. It contains no requester-scoped or operator-private configuration.",
                    "security": [],
                    "parameters": [conditional_metadata_parameter()],
                    "responses": {
                        "200": {
                            "description": "OAuth protected-resource metadata",
                            "headers": public_metadata_response_headers(),
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ProtectedResourceMetadata"}}}
                        },
                        "304": {"description": "The protected-resource metadata is unchanged", "headers": public_metadata_response_headers()}
                    }
                }
            }
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                    "description": "Exactly one Authorization header containing one Bearer token is required."
                }
            },
            "schemas": Value::Object(schemas)
        }
    });
    insert_operator_paths(&mut document);
    document
}

/// What every credential status operator operation says about its caller
/// and its place in the API.
const OPERATOR_SURFACE_NOTE: &str = "Operator surface: present only when credential status is configured and `credentialStatus.operatorClients` lists a client, and answering only a person through a listed client that the verifying issuer's `clientActorKinds` declares human; the caller's verified subject is the operator the ledger and the status audit record, keyed under the audit key. This is the HTTP form of the `evidence credential-status` subcommands and runs the same operator change.";

/// What every credential status change says about its body and key.
const OPERATOR_CHANGE_NOTE: &str = "The body names one entry as `<list-id>/<index>`, never a selector value. A repeat under the same `Idempotency-Key` and body answers the first answer and changes nothing; another body under the key answers `idempotency.key-reused`. A repeat sent while the first request still runs waits for it. A key is scoped to the caller and the action. A refused request, or one that fails, claims no key, so it can be sent again under the same key.";

fn insert_operator_schemas(schemas: &mut serde_json::Map<String, Value>) {
    schemas.insert(
        "CredentialStatusChangeRequest".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["entry", "caseReference", "reason"],
            "properties": {
                "entry": {
                    "type": "string",
                    "description": "The list identifier at the end of the credential's status list URI, a slash, and the credential's idx.",
                    "pattern": "^[A-Za-z0-9_-]{22}/(0|[1-9][0-9]{0,9})$"
                },
                "caseReference": {
                    "type": "string",
                    "description": "The case this change belongs to: 1 to 256 bytes with no control characters. Only its keyed reference is stored.",
                    "minLength": 1,
                    "maxLength": 256
                },
                "reason": {
                    "type": "string",
                    "description": "The closed reason category.",
                    "pattern": "^[a-z][a-z0-9-]{0,63}$"
                }
            }
        }),
    );
    schemas.insert(
        "CredentialStatusOperatorReport".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["action", "matched", "changed", "unchanged", "refused"],
            "properties": {
                "action": {"type": "string", "enum": ["suspend", "revoke", "reinstate"]},
                "matched": {"type": "integer", "minimum": 1, "description": "Entries the change named."},
                "changed": {"type": "integer", "minimum": 0},
                "unchanged": {"type": "integer", "minimum": 0, "description": "Entries that already held the requested status."},
                "refused": {
                    "type": "object",
                    "description": "Refused entries counted by closed reason; empty in a 200 answer.",
                    "maxProperties": 0
                }
            }
        }),
    );
    schemas.insert(
        "PendingReinstatementPage".to_string(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["items"],
            "properties": {
                "items": {
                    "type": "array",
                    "maxItems": 100,
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["entry", "requirement", "sourceRevision", "observedAt"],
                        "properties": {
                            "entry": {"type": "string", "description": "The entry to reinstate, as `<list-id>/<index>`."},
                            "requirement": {"type": "string", "description": "The requirement the entry was issued for."},
                            "sourceRevision": {"type": "integer", "minimum": 1, "description": "The observed source revision that maps to valid."},
                            "observedAt": {"type": "string", "format": "date-time", "description": "The source's capture time of that change."}
                        }
                    }
                },
                "nextCursor": {"type": "string", "description": "The cursor of the next page; absent on the last page."}
            }
        }),
    );
}

fn insert_operator_paths(document: &mut Value) {
    let change = |operation_id: &str, summary: &str, refused: &str| {
        json!({
            "post": {
                "operationId": operation_id,
                "summary": summary,
                "description": format!("{OPERATOR_SURFACE_NOTE} {OPERATOR_CHANGE_NOTE} {refused}"),
                "security": [{"bearerAuth": []}],
                "parameters": [{
                    "name": "Idempotency-Key",
                    "in": "header",
                    "required": true,
                    "description": "The caller's key for this request. A retry with the same key and body answers the first outcome; another body under the key is refused.",
                    "schema": {"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]+$"}
                }],
                "requestBody": {
                    "required": true,
                    "content": {"application/json": {"schema": {"$ref": "#/components/schemas/CredentialStatusChangeRequest"}}}
                },
                "responses": {
                    "200": {
                        "description": "The entry holds the requested status: changed now, or already",
                        "headers": response_headers(None),
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/CredentialStatusOperatorReport"}}}
                    },
                    "400": {
                        "description": "The idempotency key, the media type or the body is invalid",
                        "headers": response_headers(None),
                        "content": problem_content(&["evidence.invalid-request"])
                    },
                    "401": {
                        "description": "Authentication failed",
                        "headers": response_headers(Some(("WWW-Authenticate", authentication_challenge_header()))),
                        "content": problem_content(&["auth.invalid-credential", "platform.task-grant.development-assertion"])
                    },
                    "403": {
                        "description": "The bearer is not a person through a listed operator client",
                        "headers": response_headers(None),
                        "content": problem_content(&["evidence.denied"])
                    },
                    "404": {
                        "description": "No such entry",
                        "headers": response_headers(None),
                        "content": problem_content(&["resource.not-found"])
                    },
                    "409": {
                        "description": "The key names another request, or the entry's status does not allow the change",
                        "headers": response_headers(None),
                        "content": problem_content(&["idempotency.key-reused", "credential-status.transition-refused"])
                    },
                    "503": {
                        "description": "The status ledger or the audit could not take the change; nothing changed, and a repeat under the key runs it",
                        "headers": response_headers(None),
                        "content": problem_content(&["service.unavailable"])
                    }
                }
            }
        })
    };
    let paths = document["paths"]
        .as_object_mut()
        .expect("the document has paths");
    paths.insert(
        "/v1/operator/credential-status/pending".to_string(),
        json!({
            "get": {
                "operationId": "listPendingReinstatements",
                "summary": "List suspended entries whose source now says valid",
                "description": format!("{OPERATOR_SURFACE_NOTE} A page lists entries in list and index order; reinstating an entry approves it. No item carries a selector value."),
                "security": [{"bearerAuth": []}],
                "parameters": [
                    {
                        "name": "cursor",
                        "in": "query",
                        "required": false,
                        "description": "The nextCursor of the previous page.",
                        "schema": {"type": "string", "maxLength": 256}
                    },
                    {
                        "name": "limit",
                        "in": "query",
                        "required": false,
                        "description": "At most this many items, 1 to 100; 50 when absent.",
                        "schema": {"type": "integer", "minimum": 1, "maximum": 100}
                    }
                ],
                "responses": {
                    "200": {
                        "description": "One page of pending reinstatements",
                        "headers": response_headers(None),
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/PendingReinstatementPage"}}}
                    },
                    "400": {
                        "description": "The query names anything but a cursor this route handed out and a limit from 1 to 100",
                        "headers": response_headers(None),
                        "content": problem_content(&["evidence.invalid-request"])
                    },
                    "401": {
                        "description": "Authentication failed",
                        "headers": response_headers(Some(("WWW-Authenticate", authentication_challenge_header()))),
                        "content": problem_content(&["auth.invalid-credential", "platform.task-grant.development-assertion"])
                    },
                    "403": {
                        "description": "The bearer is not a person through a listed operator client",
                        "headers": response_headers(None),
                        "content": problem_content(&["evidence.denied"])
                    },
                    "503": {
                        "description": "The status ledger could not be read",
                        "headers": response_headers(None),
                        "content": problem_content(&["service.unavailable"])
                    }
                }
            }
        }),
    );
    paths.insert(
        "/v1/operator/credential-status/suspensions".to_string(),
        change(
            "suspendCredentialStatus",
            "Suspend one status entry",
            "A revoked entry answers `credential-status.transition-refused`.",
        ),
    );
    paths.insert(
        "/v1/operator/credential-status/revocations".to_string(),
        change(
            "revokeCredentialStatus",
            "Revoke one status entry",
            "Revocation is final: no later change moves the entry.",
        ),
    );
    paths.insert(
        "/v1/operator/credential-status/reinstatements".to_string(),
        change(
            "reinstateCredentialStatus",
            "Move one suspended status entry back to valid",
            "This also approves a pending reinstatement. A revoked entry answers `credential-status.transition-refused`.",
        ),
    );
}

fn authentication_challenge_header() -> Value {
    json!({
        "schema": {
            "type": "string",
            "pattern": "^Bearer realm=\\\"registry-evidence\\\", resource_metadata=\\\"https?://[^\\\"]+/\\.well-known/oauth-protected-resource\\\"$"
        }
    })
}

#[cfg(test)]
pub(crate) fn assert_served_problem(
    path: &str,
    method: &str,
    body: &Value,
    code: crate::problem::ProblemCode,
    failed_check: Option<&str>,
) {
    let documents = documents().expect("published contracts generate");
    let document: Value = serde_json::from_str(&documents[OPENAPI_FILE]).expect("OpenAPI parses");
    let status = code.status().as_u16().to_string();
    let mut schema = document["paths"][path][method]["responses"][&status]["content"]
        ["application/problem+json"]["schema"]
        .clone();
    schema["components"] = document["components"].clone();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .expect("published response schema compiles");
    let trace = body["traceId"].as_str().expect("public trace ID");
    let trace = registry_platform_httpsec::TraceId::parse(trace).expect("trace ID parses");
    let mut expected = serde_json::to_value(code.body(trace)).expect("problem serializes");
    if let Some(check) = failed_check {
        expected["failedCheck"] = json!(check);
    }
    assert_eq!(*body, expected);
    assert!(
        validator.is_valid(body),
        "response does not match {path} {method} {status}: {body}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_schemas_say_they_describe_one_release() {
        let documents = documents().expect("contracts generate");
        for file in RESPONSE_SCHEMA_FILES {
            let schema: Value = serde_json::from_str(&documents[file]).expect("schema JSON");
            let comment = schema["$comment"].as_str().unwrap_or_default();
            assert!(
                comment.ends_with(RESPONSE_EMISSION_NOTE),
                "{file}: {comment}"
            );
        }
        // Requests, the signed and credential formats, the experimental public
        // check, and the OpenAPI document, which embeds the schemas, carry no
        // note.
        let unannotated = [
            REQUEST_SCHEMA_FILE,
            REQUEST_BATCH_SCHEMA_FILE,
            EVIDENCE_SCHEMA_FILE,
            JWS_SCHEMA_FILE,
            UNSIGNED_ENVELOPE_SCHEMA_FILE,
            SD_JWT_VC_BATCH_SCHEMA_FILE,
            PUBLIC_CHECK_REQUEST_SCHEMA_FILE,
            PUBLIC_CHECK_ANSWER_SCHEMA_FILE,
            OPENAPI_FILE,
        ];
        for file in unannotated {
            assert!(!documents[file].contains(RESPONSE_EMISSION_NOTE), "{file}");
        }
        assert_eq!(
            documents.len(),
            RESPONSE_SCHEMA_FILES.len() + unannotated.len(),
            "every generated document is classified"
        );
    }

    #[test]
    fn every_json_schema_is_valid_draft_2020_12() {
        for schema in [
            request_schema(),
            request_batch_schema(),
            request_batch_response_schema(),
            evidence_schema(),
            definitions_schema(),
            jws_schema(),
            problem_schema(),
            jwks_schema(),
            public_check_request_schema(),
            public_check_answer_schema(),
        ] {
            JSONSchema::options()
                .with_draft(Draft::Draft202012)
                .should_validate_formats(true)
                .compile(&schema)
                .expect("generated schema compiles");
        }

        // The unsigned envelope references the Evidence payload schema by its
        // canonical identifier, so that document is registered for offline
        // compilation.
        JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .with_document(EVIDENCE_SCHEMA_ID.to_string(), evidence_schema())
            .compile(&unsigned_envelope_schema())
            .expect("generated unsigned envelope schema compiles");
    }

    #[test]
    fn definitions_v1_intentionally_requires_the_bounded_holder_batch_ceiling() {
        let schema = definitions_schema();
        assert_eq!(schema["$id"], DEFINITIONS_SCHEMA_ID);
        assert!(schema["required"]
            .as_array()
            .expect("definitions required members are an array")
            .iter()
            .any(|member| member == "maximumHolderBoundBatchSize"));
        assert_eq!(
            schema["properties"]["maximumHolderBoundBatchSize"]["minimum"],
            json!(1)
        );
        assert_eq!(
            schema["properties"]["maximumHolderBoundBatchSize"]["maximum"],
            json!(MAXIMUM_HOLDER_BOUND_BATCH_SIZE)
        );

        let compiled = JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .compile(&schema)
            .expect("definitions schema compiles");
        let mut document = json!({
            "schema": "registry.evidence-definitions/v1",
            "assuranceProfile": "local",
            "audience": "urn:example:audience",
            "issuedBy": "urn:example:issuer",
            "providedBy": "urn:example:provider",
            "maximumHolderBoundBatchSize": 1,
            "definitions": []
        });
        assert!(compiled.is_valid(&document));
        document
            .as_object_mut()
            .expect("definitions document is an object")
            .remove("maximumHolderBoundBatchSize");
        assert!(
            !compiled.is_valid(&document),
            "the retained v1 identity intentionally has a new required member"
        );
        document["maximumHolderBoundBatchSize"] = json!(17);
        assert!(!compiled.is_valid(&document));
    }

    #[test]
    fn definitions_publish_the_selector_aggregate_ceiling() {
        let schema = definitions_schema();
        let selector = &schema["$defs"]["selector"];
        assert!(
            selector["required"]
                .as_array()
                .expect("selector required members are an array")
                .iter()
                .any(|member| member == "maximumAggregateBytes"),
            "selector schema must require maximumAggregateBytes"
        );
        let property = &selector["properties"]["maximumAggregateBytes"];
        assert_eq!(property["type"], json!("integer"));
        assert_eq!(property["minimum"], json!(1));
        assert_eq!(property["maximum"], json!(8192));
        assert_eq!(
            property["description"],
            json!("The most bytes this selector's values may take together. Each string, date, uuid or controlled-code value counts its UTF-8 bytes, an integer its decimal digits and any minus sign, a boolean 1.")
        );

        let compiled = JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .compile(&schema)
            .expect("definitions schema compiles");
        let base = json!({
            "schema": "registry.evidence-definitions/v1",
            "assuranceProfile": "production",
            "audience": "https://client.example.test",
            "issuedBy": "urn:example:issuer",
            "providedBy": "https://evidence.example.test",
            "maximumHolderBoundBatchSize": 1,
            "definitions": [{
                "handle": "membership",
                "requirement": "urn:example:requirement:membership:v1",
                "configurationRevision": format!("sha256:{}", "0".repeat(64)),
                "kind": "criterion",
                "channel": "source",
                "evidenceType": "urn:example:evidence-type:membership:v1",
                "purpose": "casework",
                "responseFormats": ["signed-jws"],
                "referenceFrameworks": ["urn:example:framework:v1"],
                "subjects": [{
                    "role": "subject",
                    "cardinality": "one",
                    "selector": {
                        "profile": "person-v1",
                        "valueOrigin": "request",
                        "maximumAggregateBytes": 420,
                        "fields": [{"type": "string", "name": "person_id", "minimumBytes": 1, "maximumBytes": 96}]
                    }
                }],
                "alternatives": [{
                    "channel": "holder-presented",
                    "responseFormats": ["signed-jws"],
                    "subjects": [{
                        "role": "subject",
                        "cardinality": "one",
                        "selector": {
                            "profile": "session-v1",
                            "valueOrigin": "request",
                            "maximumAggregateBytes": 640,
                            "fields": [{"type": "string", "name": "session_id", "minimumBytes": 1, "maximumBytes": 128}]
                        }
                    }]
                }],
                "concepts": [{
                    "handle": "member",
                    "concept": "urn:example:concept:member",
                    "required": true,
                    "form": {"type": "boolean"}
                }]
            }]
        });
        assert!(
            compiled.is_valid(&base),
            "valid document with ceilings passes"
        );

        let mut missing_primary = base.clone();
        missing_primary["definitions"][0]["subjects"][0]["selector"]
            .as_object_mut()
            .unwrap()
            .remove("maximumAggregateBytes");
        assert!(
            !compiled.is_valid(&missing_primary),
            "omitting maximumAggregateBytes on a primary selector must fail"
        );

        let mut missing_alternative = base.clone();
        missing_alternative["definitions"][0]["alternatives"][0]["subjects"][0]["selector"]
            .as_object_mut()
            .unwrap()
            .remove("maximumAggregateBytes");
        assert!(
            !compiled.is_valid(&missing_alternative),
            "omitting maximumAggregateBytes on an alternative selector must fail"
        );

        for invalid in [json!(0), json!(8193), json!(-1), json!("420")] {
            let mut out_of_range = base.clone();
            out_of_range["definitions"][0]["subjects"][0]["selector"]["maximumAggregateBytes"] =
                invalid.clone();
            assert!(
                !compiled.is_valid(&out_of_range),
                "invalid maximumAggregateBytes {invalid} must fail"
            );
        }
    }

    #[test]
    fn definitions_publish_closed_optional_and_list_verification_policy() {
        let compiled = JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .compile(&definitions_schema())
            .expect("definitions schema compiles");
        let mut document = json!({
            "schema": "registry.evidence-definitions/v1",
            "assuranceProfile": "production",
            "audience": "https://client.example.test",
            "issuedBy": "urn:example:issuer",
            "providedBy": "https://evidence.example.test",
            "maximumHolderBoundBatchSize": 1,
            "definitions": [{
                "handle": "membership",
                "requirement": "urn:example:requirement:membership:v1",
                "configurationRevision": format!("sha256:{}", "0".repeat(64)),
                "kind": "information-requirement",
                "evidenceType": "urn:example:evidence-type:membership:v1",
                "purpose": "casework",
                "responseFormats": ["signed-jws", "sd-jwt-vc"],
                "referenceFrameworks": ["urn:example:framework:v1"],
                "subjects": [{
                    "role": "subject",
                    "cardinality": "one",
                    "selector": {
                        "profile": "person-v1",
                        "valueOrigin": "request",
                        "maximumAggregateBytes": 96,
                        "fields": [{"type": "string", "name": "person_id", "minimumBytes": 1, "maximumBytes": 96}]
                    }
                }],
                "concepts": [{
                    "handle": "categories",
                    "concept": "urn:example:concept:categories",
                    "required": false,
                    "form": {
                        "type": "list",
                        "items": "string",
                        "minimumItems": 1,
                        "maximumItems": 3,
                        "unique": true
                    }
                }]
            }]
        });
        assert!(compiled.is_valid(&document));
        document["definitions"][0]["concepts"][0]["form"]["unique"] = json!(false);
        assert!(!compiled.is_valid(&document));
        document["definitions"][0]["concepts"][0]["form"]["unique"] = json!(true);
        document["definitions"][0]["concepts"][0]["internalConstraint"] = json!("protected");
        assert!(!compiled.is_valid(&document));
    }

    fn definitions_with_form(form: Value) -> Value {
        json!({
            "schema": "registry.evidence-definitions/v1",
            "assuranceProfile": "production",
            "audience": "https://client.example.test",
            "issuedBy": "urn:example:issuer",
            "providedBy": "https://evidence.example.test",
            "maximumHolderBoundBatchSize": 1,
            "definitions": [{
                "handle": "membership",
                "requirement": "urn:example:requirement:membership:v1",
                "configurationRevision": format!("sha256:{}", "0".repeat(64)),
                "kind": "information-requirement",
                "evidenceType": "urn:example:evidence-type:membership:v1",
                "purpose": "casework",
                "responseFormats": ["signed-jws"],
                "referenceFrameworks": ["urn:example:framework:v1"],
                "subjects": [{
                    "role": "subject",
                    "cardinality": "one",
                    "selector": {
                        "profile": "person-v1",
                        "valueOrigin": "request",
                        "maximumAggregateBytes": 96,
                        "fields": [{"type": "string", "name": "person_id", "minimumBytes": 1, "maximumBytes": 96}]
                    }
                }],
                "concepts": [{
                    "handle": "member",
                    "concept": "urn:example:concept:member",
                    "required": true,
                    "form": form
                }]
            }]
        })
    }

    /// Every form is a mapping named by `type`, and each refuses what it does
    /// not declare.
    #[test]
    fn definitions_publish_each_concept_form_tagged_by_type() {
        let compiled = JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .compile(&definitions_schema())
            .expect("definitions schema compiles");
        let document = definitions_with_form;
        for form in [
            "boolean",
            "integer",
            "string",
            "date-bucket",
            "time-bucket",
            "entity-reference",
            "structured",
        ] {
            assert!(
                compiled.is_valid(&document(json!({"type": form}))),
                "{form}"
            );
            assert!(!compiled.is_valid(&document(json!(form))), "{form}");
            assert!(
                !compiled.is_valid(&document(json!({"type": form, "unique": true}))),
                "{form}"
            );
        }
        let list = json!({"items": "string", "minimumItems": 1, "maximumItems": 3, "unique": true});
        assert!(!compiled.is_valid(&document(json!({"list": list}))));
        assert!(!compiled.is_valid(&document(list)));
        assert!(!compiled.is_valid(&document(json!({"type": "decimal"}))));
        assert!(!compiled.is_valid(&document(json!({}))));
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "the test reads the published definitions contract, not operator configuration"
    )]
    fn the_definitions_contract_accepts_display_and_refuses_unknown_display_members() {
        let schema: Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/contracts/definitions.schema.yaml"
        ))
        .expect("definitions contract parses");
        let published = JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .compile(&schema)
            .expect("published definitions contract compiles");
        let accepts = |document: &Value| {
            let valid =
                definitions_contract_accepts(document).expect("definitions schema compiles");
            assert_eq!(valid, published.is_valid(document));
            valid
        };
        let mut document = definitions_with_form(json!({"type": "structured"}));
        document["definitions"][0]["responseFormats"] = json!(["signed-jws", "sd-jwt-vc-batch"]);
        assert!(accepts(&document));

        document["issuerDisplay"] = json!({"label": {"fr": "Registre"}});
        document["definitions"][0]["label"] = json!("Membership");
        document["definitions"][0]["concepts"][0]["label"] = json!({"fr": "Membre"});
        assert!(accepts(&document));

        document["issuerDisplay"] = json!({
            "label": "Registry",
            "logo": {"uri": "https://example.org/seal.png", "altText": "Seal"}
        });
        let definition = &mut document["definitions"][0];
        definition["label"] = json!({"en": "Membership", "fr": "Adhésion", "ta": "அ".repeat(256)});
        definition["display"] = json!({
            "order": ["member"],
            "logo": {"uri": "https://example.org/card.png?v=3", "altText": {"en": "Card"}},
            "backgroundColor": "#12107C",
            "textColor": "#ffffff"
        });
        definition["concepts"][0]["label"] = json!("Member");
        definition["concepts"][0]["sdJwtVcClaim"] = json!("member_details");
        assert!(accepts(&document));
        assert_model_shape::<EvidenceDefinitions>(
            "EvidenceDefinitions",
            &definitions_schema(),
            true,
        )
        .expect("discovery model and contract agree");

        for path in [
            "/issuerDisplay",
            "/issuerDisplay/logo",
            "/definitions/0/display",
            "/definitions/0/display/logo",
        ] {
            let mut invalid = document.clone();
            invalid.pointer_mut(path).expect("display object")["description"] = json!("Private");
            assert!(!accepts(&invalid), "accepted unknown member at {path}");
        }

        let mut too_many_languages = json!({});
        for index in 0..33 {
            too_many_languages[format!("en-{index}")] = json!("Member");
        }
        let logo_prefix = "https://example.org/";
        let long_uri = format!("{logo_prefix}{}", "x".repeat(2049 - logo_prefix.len()));
        for (path, replacement) in [
            ("/issuerDisplay", json!({})),
            ("/issuerDisplay/label", json!(false)),
            (
                "/issuerDisplay/label",
                json!({"abcdefg-abcdefgh-abcdefgh-abcdefgh-a": "Registry"}),
            ),
            ("/issuerDisplay/logo", json!({"altText": "Seal"})),
            ("/issuerDisplay/logo/uri", json!("http://example.org/seal")),
            ("/issuerDisplay/logo/uri", json!(long_uri)),
            ("/issuerDisplay/logo/altText", json!("")),
            ("/definitions/0/label", json!({})),
            ("/definitions/0/label", json!({"en_US": "Membership"})),
            ("/definitions/0/label/en", json!(42)),
            ("/definitions/0/label/fr", json!("x".repeat(257))),
            ("/definitions/0/label/ta", json!("அ".repeat(257))),
            ("/definitions/0/label/fr", json!("x\u{202e}")),
            ("/definitions/0/display", json!({"textColor": "#FFFFFF"})),
            ("/definitions/0/display/order", json!(["member", "member"])),
            ("/definitions/0/display/logo/altText", json!([])),
            ("/definitions/0/display/backgroundColor", json!("#123")),
            ("/definitions/0/display/textColor", json!("#GGGGGG")),
            ("/definitions/0/concepts/0/label", too_many_languages),
            ("/definitions/0/concepts/0/label", json!("x".repeat(257))),
            (
                "/definitions/0/concepts/0/sdJwtVcClaim",
                json!("x".repeat(65)),
            ),
            ("/definitions/0/concepts/0/form/type", json!("boolean")),
        ] {
            let mut invalid = document.clone();
            *invalid.pointer_mut(path).expect("existing member") = replacement;
            assert!(!accepts(&invalid), "accepted invalid member at {path}");
        }
    }

    #[test]
    fn discovery_omits_empty_display() {
        let mut document = definitions_with_form(json!({"type": "boolean"}));
        document["definitions"][0]["display"] = json!({"order": []});
        let definitions: EvidenceDefinitions =
            serde_json::from_value(document).expect("empty display reads");
        let wire = serde_json::to_value(definitions).expect("definitions serialize");
        assert!(wire["definitions"][0].get("display").is_none());
    }

    #[test]
    fn openapi_document_is_valid_utoipa_model() {
        let document = openapi_document(
            &request_schema(),
            &request_batch_schema(),
            &request_batch_response_schema(),
            &evidence_schema(),
            &definitions_schema(),
            &jws_schema(),
            &unsigned_envelope_schema(),
            &sd_jwt_vc_batch_envelope_schema(),
            &problem_schema(),
            &jwks_schema(),
        );
        for (name, schema) in document["components"]["schemas"]
            .as_object()
            .expect("component schemas are an object")
        {
            serde_json::from_value::<utoipa::openapi::RefOr<utoipa::openapi::Schema>>(
                schema.clone(),
            )
            .unwrap_or_else(|error| panic!("component schema {name} is invalid: {error}"));
        }
        serde_json::from_value::<utoipa::openapi::OpenApi>(document)
            .expect("generated OpenAPI parses as OpenAPI 3.1");
    }

    #[test]
    fn openapi_has_only_the_version_one_routes_and_exact_success_media() {
        let document = openapi_document(
            &request_schema(),
            &request_batch_schema(),
            &request_batch_response_schema(),
            &evidence_schema(),
            &definitions_schema(),
            &jws_schema(),
            &unsigned_envelope_schema(),
            &sd_jwt_vc_batch_envelope_schema(),
            &problem_schema(),
            &jwks_schema(),
        );
        let paths = document["paths"].as_object().expect("paths is an object");
        assert_eq!(
            paths.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "/.well-known/evidence/jwks.json",
                "/.well-known/jwt-vc-issuer",
                "/.well-known/oauth-protected-resource",
                "/catalog.jsonld",
                "/health",
                "/openapi.json",
                "/ready",
                "/status/v1/lists/{list_id}",
                "/status/v1/source-changes",
                "/v1/evidence",
                "/v1/evidence-definitions",
                "/v1/evidence/batch",
                "/v1/operator/credential-status/pending",
                "/v1/operator/credential-status/reinstatements",
                "/v1/operator/credential-status/revocations",
                "/v1/operator/credential-status/suspensions",
                "/v1/public-check"
            ]
        );
        assert!(
            document["paths"]["/openapi.json"]["get"]["responses"]["200"]["content"]
                ["application/json"]
                .is_object()
        );
        assert_eq!(
            document["paths"]["/openapi.json"]["get"]["security"],
            json!([])
        );
        assert_eq!(
            document["paths"]["/catalog.jsonld"]["get"]["security"],
            json!([])
        );
        assert_eq!(
            document["paths"]["/catalog.jsonld"]["get"]["responses"]["200"]["content"],
            json!({
                "application/ld+json;profile=\"https://registrystack.org/discovery/profile/v1\"":
                    {"schema": {"type": "object"}}
            })
        );
        assert!(
            document["paths"]["/v1/evidence"]["post"]["responses"]["200"]["content"]
                ["application/jose+json"]
                .is_object()
        );
        assert!(
            document["paths"]["/v1/evidence"]["post"]["responses"]["200"]["content"]
                ["application/vnd.registrystack.evidence-unsigned+json"]
                .is_object()
        );
        assert!(
            document["paths"]["/v1/evidence"]["post"]["responses"]["200"]["content"]
                ["application/dc+sd-jwt"]
                .is_object()
        );
        assert_eq!(
            document["paths"]["/v1/evidence/batch"]["post"]["responses"]
                .as_object()
                .expect("request-batch responses are an object")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["200", "400", "401", "403", "406", "429", "503"]
        );
        assert!(
            document["paths"]["/v1/evidence/batch"]["post"]["responses"]["200"]["content"]
                [EVIDENCE_REQUEST_BATCH_MEDIA_TYPE]
                .is_object()
        );
        assert_eq!(
            document["paths"]["/v1/evidence"]["post"]["responses"]["406"]["content"]
                ["application/problem+json"]["schema"]["allOf"][1]["properties"]["code"]["enum"],
            json!(["format.unsupported"])
        );
        for response in document["paths"]["/v1/evidence"]["post"]["responses"]
            .as_object()
            .expect("evidence responses are an object")
            .values()
        {
            assert_eq!(
                response["headers"]["Vary"]["schema"]["enum"],
                json!(["Accept"])
            );
        }
        assert!(
            document["paths"]["/v1/evidence-definitions"]["get"]["responses"]["200"]["content"]
                ["application/json"]
                .is_object()
        );
        assert!(
            document["paths"]["/.well-known/evidence/jwks.json"]["get"]["responses"]["200"]
                ["content"]["application/jwk-set+json"]
                .is_object()
        );
        assert!(
            document["paths"]["/.well-known/jwt-vc-issuer"]["get"]["responses"]["200"]["content"]
                ["application/json"]
                .is_object()
        );
        assert_eq!(
            document["components"]["schemas"]["FlattenedJws"]["properties"]["payload"]
                ["x-decoded-schema"]["$ref"],
            json!("#/components/schemas/Evidence")
        );
        assert_eq!(
            document["components"]["schemas"]["EvidenceProtectedHeader"]["properties"]["alg"]
                ["enum"],
            json!(["ES256"])
        );

        for (path, operations) in paths {
            for operation in operations
                .as_object()
                .expect("each Version 1 path is an object of operations")
                .values()
            {
                for (status, response) in operation["responses"]
                    .as_object()
                    .expect("responses is an object")
                {
                    // A served status list is public and cacheable for at
                    // most its ttl, so its max-age varies with the token.
                    if path == "/status/v1/lists/{list_id}" && status == "200" {
                        assert_eq!(
                            response["headers"]["Cache-Control"]["schema"]["pattern"],
                            json!("^public, max-age=[0-9]+$")
                        );
                        continue;
                    }
                    let expected = if response["headers"]["ETag"].is_object() {
                        json!(["public, max-age=600"])
                    } else {
                        json!(["no-store"])
                    };
                    assert_eq!(
                        response["headers"]["Cache-Control"]["schema"]["enum"],
                        expected
                    );
                }
            }
        }

        assert_eq!(
            problem_codes(&document["paths"]["/v1/evidence"]["post"]["responses"]["401"]),
            [
                "auth.invalid-credential",
                "platform.task-grant.development-assertion"
            ]
        );
        let refused_source_change =
            &document["paths"]["/status/v1/source-changes"]["post"]["responses"]["401"];
        assert_eq!(
            problem_codes(refused_source_change),
            ["auth.invalid-credential"]
        );
        assert!(refused_source_change["headers"]["WWW-Authenticate"].is_null());
        assert_eq!(
            document["paths"]["/ready"]["get"]["responses"]["503"]["content"]
                ["application/problem+json"]["schema"]["allOf"][1]["properties"]["code"]["enum"],
            json!(["service.unavailable"])
        );
    }

    fn problem_codes(response: &Value) -> Vec<&str> {
        let schema = &response["content"]["application/problem+json"]["schema"];
        let variants = match schema["oneOf"].as_array() {
            Some(variants) => variants.iter().collect::<Vec<_>>(),
            None => vec![schema],
        };
        variants
            .into_iter()
            .map(|variant| {
                variant["allOf"][1]["properties"]["code"]["enum"][0]
                    .as_str()
                    .expect("each problem variant names its code")
            })
            .collect()
    }

    #[test]
    fn call_context_refusals_are_declared_only_on_bearer_operations() {
        let document: Value = serde_json::from_str(
            served_openapi_document().expect("served OpenAPI document builds"),
        )
        .expect("OpenAPI parses");
        let mut routes = BTreeMap::<_, Vec<_>>::new();
        for (path, operations) in document["paths"].as_object().expect("paths") {
            for (method, operation) in operations.as_object().expect("operations") {
                for (status, response) in operation["responses"].as_object().expect("responses") {
                    if !response["content"]["application/problem+json"].is_object() {
                        continue;
                    }
                    let route = (path.as_str(), method.as_str(), status.as_str());
                    for code in problem_codes(response) {
                        routes.entry(code).or_default().push(route);
                    }
                }
            }
        }
        for (code, status) in [
            ("call-context.invalid", "400"),
            ("acting-for.unsupported", "403"),
        ] {
            assert_eq!(
                routes[code],
                [
                    ("/v1/evidence", "post", status),
                    ("/v1/evidence-definitions", "get", status),
                    ("/v1/evidence/batch", "post", status),
                ],
                "{code}"
            );
        }
    }

    #[test]
    fn openapi_describes_the_unauthenticated_public_check_and_its_preflight() {
        let document = openapi_document(
            &request_schema(),
            &request_batch_schema(),
            &request_batch_response_schema(),
            &evidence_schema(),
            &definitions_schema(),
            &jws_schema(),
            &unsigned_envelope_schema(),
            &sd_jwt_vc_batch_envelope_schema(),
            &problem_schema(),
            &jwks_schema(),
        );
        let path = document["paths"][PUBLIC_CHECK_ROUTE]
            .as_object()
            .expect("the public check path is described");
        assert_eq!(
            path.keys().map(String::as_str).collect::<Vec<_>>(),
            ["options", "post"]
        );

        let post = &path["post"];
        assert_eq!(post["security"], json!([]));
        assert_eq!(
            post["requestBody"]["content"]
                .as_object()
                .expect("request content is an object")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["application/json"]
        );
        assert_eq!(
            post["requestBody"]["content"]["application/json"]["schema"]["$ref"],
            json!("#/components/schemas/PublicCheckRequest")
        );
        let responses = post["responses"]
            .as_object()
            .expect("public check responses are an object");
        assert_eq!(
            responses.keys().map(String::as_str).collect::<Vec<_>>(),
            ["200", "400", "404", "503"]
        );
        assert_eq!(
            responses["200"]["content"]["application/json"]["schema"]["$ref"],
            json!("#/components/schemas/PublicCheckAnswer")
        );
        assert_eq!(
            problem_codes(&responses["400"]),
            ["evidence.invalid-request", "request.selector-invalid"]
        );
        assert_eq!(problem_codes(&responses["404"]), ["resource.not-found"]);
        assert_eq!(
            problem_codes(&responses["503"]),
            ["source.unavailable", "service.unavailable"]
        );
        for response in responses.values() {
            assert_eq!(
                response["headers"]["Access-Control-Allow-Origin"]["schema"]["enum"],
                json!(["*"])
            );
            assert!(response["headers"]["Access-Control-Allow-Credentials"].is_null());
            assert!(response["headers"]["WWW-Authenticate"].is_null());
        }

        let options = &path["options"];
        assert_eq!(options["security"], json!([]));
        assert!(options["requestBody"].is_null());
        let preflight = options["responses"]
            .as_object()
            .expect("preflight responses are an object");
        assert_eq!(
            preflight.keys().map(String::as_str).collect::<Vec<_>>(),
            ["200"]
        );
        let headers = &preflight["200"]["headers"];
        assert!(preflight["200"]["content"].is_null());
        for (name, value) in [
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Methods", "POST"),
            (
                "Access-Control-Allow-Headers",
                "content-type,registry-client",
            ),
            ("Access-Control-Max-Age", "600"),
            ("Cache-Control", "no-store"),
        ] {
            assert_eq!(headers[name]["schema"]["enum"], json!([value]), "{name}");
        }
        assert!(headers["Access-Control-Allow-Credentials"].is_null());

        // The route mints its own trace, so no response of it may promise to
        // retain the caller's.
        for response in responses.values().chain(preflight.values()) {
            let trace = &response["headers"]["traceparent"];
            assert_eq!(trace["schema"]["pattern"], json!(TRACEPARENT_PATTERN));
            let description = trace["description"]
                .as_str()
                .expect("the trace header is described");
            assert!(description.contains("never read"), "{description}");
            assert!(!description.contains("retained"), "{description}");
        }

        let schemas = &document["components"]["schemas"];
        assert_eq!(
            schemas["PublicCheckAnswer"]["properties"]["schema"]["enum"],
            json!([PUBLIC_CHECK_ANSWER_SCHEMA])
        );
        assert!(schemas["PublicCheckAnswer"]["$id"].is_null());
        assert!(schemas["PublicCheckRequest"]["$schema"].is_null());
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "the test reads back the published contract YAML to compare it with the served schema; it reads no operator configuration"
    )]
    fn public_check_contracts_are_the_hand_written_yaml_schemas() {
        let request: Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/contracts/public-check-request.schema.yaml"
        ))
        .expect("public check request contract parses");
        let answer: Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/contracts/public-check-answer.schema.yaml"
        ))
        .expect("public check answer contract parses");
        assert_eq!(public_check_request_schema(), request);
        assert_eq!(public_check_answer_schema(), answer);
        assert_eq!(request["$id"], PUBLIC_CHECK_REQUEST_SCHEMA_ID);
        assert_eq!(answer["$id"], PUBLIC_CHECK_ANSWER_SCHEMA_ID);
    }

    #[test]
    fn public_check_schemas_refuse_what_the_route_refuses() {
        let compile = |schema: Value| {
            JSONSchema::options()
                .with_draft(Draft::Draft202012)
                .should_validate_formats(true)
                .compile(&schema)
                .expect("public check schema compiles")
        };
        let request = compile(public_check_request_schema());
        let code = "K7QWM4XRT5PZ3NB6VHJYDC2A";
        assert!(request.is_valid(&json!({"documentNumber": "RN-2026-004217", "checkCode": code})));
        assert!(request.is_valid(&json!({
            "documentNumber": "RN-2026-004217",
            "checkCode": code.to_ascii_lowercase()
        })));
        for refused in [
            json!({"documentNumber": "RN-2026-004217"}),
            json!({"checkCode": code}),
            json!({"documentNumber": "RN-2026-004217", "checkCode": code, "extra": "member"}),
            json!({"documentNumber": 4217, "checkCode": code}),
            json!({"documentNumber": "", "checkCode": code}),
            json!({"documentNumber": "RN-2026-004217", "checkCode": &code[1..]}),
            json!({"documentNumber": "RN-2026-004217", "checkCode": format!("{}0", &code[1..])}),
            json!({"documentNumber": "RN-2026-004217", "checkCode": format!(" {}", &code[1..])}),
            json!({"documentNumber": "RN-2026-004217", "checkCode": "K7QW-M4XR-T5PZ-3NB6-VHJY"}),
        ] {
            assert!(!request.is_valid(&refused), "{refused}");
        }

        let answer = compile(public_check_answer_schema());
        let accepted = json!({
            "schema": PUBLIC_CHECK_ANSWER_SCHEMA,
            "status": "valid",
            "fields": {"holderName": "Jordan Sample", "expiresOn": "2028-02-29"},
            "observedAt": "2026-11-08T09:14:03Z"
        });
        assert!(answer.is_valid(&accepted));
        for status in crate::public_check::PUBLIC_CHECK_STATUSES {
            let mut answered = accepted.clone();
            answered["status"] = json!(status);
            assert!(answer.is_valid(&answered), "{answered}");
        }
        for (member, value) in [
            ("schema", json!("registry.evidence.public-check/v1")),
            ("status", json!(true)),
            ("status", json!("pending")),
            ("status", json!("Valid")),
            ("fields", json!("Jordan Sample")),
            ("observedAt", json!("2026-11-08T09:14:03.750Z")),
            ("observedAt", json!("2026-11-08T09:14:03+00:00")),
        ] {
            let mut refused = accepted.clone();
            refused[member] = value;
            assert!(!answer.is_valid(&refused), "{refused}");
        }
        let mut extra = accepted.clone();
        extra["subject"] = json!("RN-2026-004217");
        assert!(!answer.is_valid(&extra));
        let mut missing = accepted;
        missing
            .as_object_mut()
            .expect("answer is an object")
            .remove("observedAt");
        assert!(!answer.is_valid(&missing));
    }

    #[test]
    fn generated_auth_challenge_requires_the_rfc_9728_metadata_link() {
        let document = openapi_document(
            &request_schema(),
            &request_batch_schema(),
            &request_batch_response_schema(),
            &evidence_schema(),
            &definitions_schema(),
            &jws_schema(),
            &unsigned_envelope_schema(),
            &sd_jwt_vc_batch_envelope_schema(),
            &problem_schema(),
            &jwks_schema(),
        );
        for (path, method) in [
            ("/v1/evidence", "post"),
            ("/v1/evidence/batch", "post"),
            ("/v1/evidence-definitions", "get"),
        ] {
            assert_eq!(
                document["paths"][path][method]["responses"]["401"]["headers"]["WWW-Authenticate"]
                    ["schema"]["pattern"],
                json!(
                    "^Bearer realm=\\\"registry-evidence\\\", resource_metadata=\\\"https?://[^\\\"]+/\\.well-known/oauth-protected-resource\\\"$"
                ),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn the_served_openapi_document_is_the_generated_release_artifact() {
        let generated = documents().expect("generated contracts build");
        assert_eq!(
            served_openapi_document().expect("served OpenAPI document builds"),
            generated[OPENAPI_FILE]
        );
    }

    #[test]
    fn jws_and_problem_schemas_are_closed() {
        let jws = jws_schema();
        assert_eq!(jws["additionalProperties"], json!(false));
        assert!(jws["properties"].get("header").is_none());

        let problem = problem_schema();
        assert_eq!(problem["additionalProperties"], json!(false));
        assert_eq!(
            problem["properties"].as_object().map(|value| value.len()),
            Some(7)
        );
    }

    #[test]
    fn schemas_accept_the_exact_public_wire_shapes() {
        let cases = [
            (
                request_schema(),
                json!({
                    "requestNonce": "r1N1mq48U3PpZ5keuZEgmA5KMC2KDrF1hT6640koy6I",
                    "requirement": "urn:example:requirement:v1",
                    "purpose": "casework",
                    "subjects": [{
                        "role": "subject",
                        "selector": {"profile": "opaque-v1", "values": {"opaque": "value"}}
                    }]
                }),
            ),
            (
                request_batch_schema(),
                json!({
                    "requirement": "urn:example:requirement:v1",
                    "purpose": "casework",
                    "items": [
                        {
                            "requestNonce": "r1N1mq48U3PpZ5keuZEgmA5KMC2KDrF1hT6640koy6I",
                            "subjects": [{
                                "role": "subject",
                                "selector": {"profile": "opaque-v1", "values": {"opaque": "one"}}
                            }]
                        },
                        {
                            "requestNonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "subjects": [{
                                "role": "subject",
                                "selector": {"profile": "opaque-v1", "values": {"opaque": "two"}}
                            }]
                        }
                    ]
                }),
            ),
            (
                request_batch_response_schema(),
                json!({
                    "schema": EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
                    "type": "EvidenceRequestBatchResponse",
                    "items": [
                        {
                            "result": "evidence",
                            "evidence": {
                                "protected": "YWxn",
                                "payload": "ZXZpZGVuY2U",
                                "signature": "a".repeat(86)
                            }
                        },
                        {"result": "evidence-not-available"}
                    ]
                }),
            ),
            (
                evidence_schema(),
                json!({
                    "schema": "registry.assertion-evidence/v1",
                    "assuranceProfile": "evidence-grade",
                    "subjectBinding": "audience-scoped",
                    "channel": "source",
                    "requestNonce": "r1N1mq48U3PpZ5keuZEgmA5KMC2KDrF1hT6640koy6I",
                    "id": "urn:ulid:01K1EXAMPLE0000000000000000",
                    "type": "Evidence",
                    "supportsRequirement": "urn:example:requirement:v1",
                    "isConformantTo": "urn:example:evidence-type:v1",
                    "issuedBy": "urn:example:issuer",
                    "providedBy": "urn:example:provider",
                    "issuedAt": "2026-08-02T00:00:00Z",
                    "observedAt": "2026-08-02T00:00:00Z",
                    "validUntil": "2026-08-03T00:00:00Z",
                    "purpose": "casework",
                    "audience": "urn:example:audience",
                    "configurationRevision": format!("sha256:{}", "0".repeat(64)),
                    "subjects": [{
                        "role": "subject",
                        "binding": format!("urn:evidence:subject:v1_{}", "a".repeat(43))
                    }],
                    "supportedValues": [{
                        "providesValueFor": "urn:example:concept",
                        "value": true
                    }]
                }),
            ),
            (
                definitions_schema(),
                json!({
                    "schema": "registry.evidence-definitions/v1",
                    "assuranceProfile": "evidence-grade",
                    "audience": "urn:example:audience",
                    "issuedBy": "urn:example:issuer",
                    "providedBy": "urn:example:provider",
                    "maximumHolderBoundBatchSize": 4,
                    "definitions": [{
                        "handle": "case-check",
                        "requirement": "urn:example:requirement:v1",
                        "configurationRevision": format!("sha256:{}", "0".repeat(64)),
                        "kind": "criterion",
                        "evidenceType": "urn:example:evidence-type:v1",
                        "purpose": "casework",
                        "responseFormats": ["signed-jws"],
                        "referenceFrameworks": ["urn:example:framework:v1"],
                        "subjects": [{
                            "role": "subject",
                            "cardinality": "one",
                            "selector": {
                                "profile": "person-v1",
                                "valueOrigin": "request",
                                "maximumAggregateBytes": 96,
                                "fields": [{
                                    "type": "string",
                                    "name": "record_reference",
                                    "minimumBytes": 1,
                                    "maximumBytes": 96
                                }]
                            }
                        }],
                        "concepts": [{
                            "handle": "eligible",
                            "concept": "urn:example:concept",
                            "required": true,
                            "form": {"type": "boolean"}
                        }]
                    }]
                }),
            ),
            (
                jws_schema(),
                json!({
                    "protected": "YWxn",
                    "payload": "ZXZpZGVuY2U",
                    "signature": "a".repeat(86)
                }),
            ),
            (
                problem_schema(),
                json!({
                    "type": "https://id.registrystack.org/problems/registry-evidence/evidence/unavailable",
                    "title": "Evidence could not be produced",
                    "status": 422,
                    "detail": "evidence could not be produced for this request",
                    "code": "evidence.unavailable",
                    "traceId": "0123456789abcdef0123456789abcdef"
                }),
            ),
            (
                jwks_schema(),
                json!({"keys": [{
                    "kty": "EC", "kid": "_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo", "alg": "ES256",
                    "crv": "P-256", "x": "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
                    "y": "GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"
                }]}),
            ),
        ];

        for (schema, instance) in cases {
            let compiled = JSONSchema::options()
                .with_draft(Draft::Draft202012)
                .should_validate_formats(true)
                .compile(&schema)
                .expect("generated schema compiles");
            assert!(compiled.is_valid(&instance), "instance: {instance}");
        }
    }

    #[test]
    fn problem_schema_accepts_development_refusal_diagnostics() {
        let schema = problem_schema();
        let compiled = JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .compile(&schema)
            .expect("problem schema compiles");
        let mut problem = json!({
            "type": "https://id.registrystack.org/problems/registry-evidence/evidence/denied",
            "title": "Evidence request is not permitted",
            "status": 403,
            "detail": "the Evidence request is not permitted",
            "code": "evidence.denied",
            "traceId": "0123456789abcdef0123456789abcdef"
        });
        assert!(compiled.is_valid(&problem));
        problem["failedCheck"] = json!("access-profile");
        assert!(compiled.is_valid(&problem));
        problem["failedCheck"] = json!(false);
        assert!(!compiled.is_valid(&problem));
        let trace = registry_platform_httpsec::TraceId::parse("0123456789abcdef0123456789abcdef")
            .expect("trace ID parses");
        for variant in ProblemCode::ALL {
            let code = variant.code();
            let status = variant.status().as_u16();
            let mut problem = json!(variant.body(trace.clone()));
            assert!(compiled.is_valid(&problem), "production {code}");
            problem["failedCheck"] = json!("key-source-unavailable");
            assert_eq!(
                compiled.is_valid(&problem),
                matches!(status, 401 | 403 | 429) || code == "service.unavailable",
                "development {code}"
            );
            problem["failedCheck"] = json!("access-profile");
            assert_eq!(
                compiled.is_valid(&problem),
                matches!(status, 401 | 403 | 429),
                "{code}"
            );
        }
    }

    #[test]
    fn problem_schema_rejects_mismatched_code_status_and_title() {
        let schema = problem_schema();
        let compiled = JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .should_validate_formats(true)
            .compile(&schema)
            .expect("problem schema compiles");
        let mismatched = json!({
            "type": "https://id.registrystack.org/problems/registry-evidence/source/unavailable",
            "title": "Evidence request is invalid",
            "status": 400,
            "detail": "the Evidence request is invalid",
            "code": "source.unavailable",
            "traceId": "0123456789abcdef0123456789abcdef"
        });
        assert!(!compiled.is_valid(&mismatched));
    }

    #[test]
    fn trace_contract_patterns_reject_zero_identifiers() {
        for (pattern, valid, invalid) in [
            (
                TRACE_ID_PATTERN,
                "0123456789abcdef0123456789abcdef",
                vec!["00000000000000000000000000000000"],
            ),
            (
                TRACEPARENT_PATTERN,
                "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
                vec![
                    "00-00000000000000000000000000000000-0123456789abcdef-01",
                    "00-0123456789abcdef0123456789abcdef-0000000000000000-01",
                ],
            ),
        ] {
            let schema = json!({"type": "string", "pattern": pattern});
            let compiled = JSONSchema::options()
                .with_draft(Draft::Draft202012)
                .compile(&schema)
                .expect("trace pattern compiles");
            assert!(compiled.is_valid(&json!(valid)));
            for value in invalid {
                assert!(!compiled.is_valid(&json!(value)), "{value}");
            }
        }
    }
}
