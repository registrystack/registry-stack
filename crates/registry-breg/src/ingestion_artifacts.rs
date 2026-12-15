// SPDX-License-Identifier: Apache-2.0

//! Shared OpenAPI emitter for durable, caller-driven ingestion runs.
//!
//! Compiled static artifacts (`generated/openapi.json`) emit the union of all
//! compiled profiles holding the entity's `batch` or `import` route. The
//! runtime `GET /openapi.json` surface reuses this same emitter for each
//! caller-authorized surface whose verified claims carry a principal.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::artifacts::OpenApiAccessProfiles;
use crate::compiler::IngestionApiOperation;
use crate::contract::{BatchSource, Operation};
use crate::model::{CompiledEntity, CompiledRoute, CompiledRouteInventory};
use crate::problem::ProblemCode;

/// The largest integer every JSON-number consumer decodes exactly (2^53 - 1,
/// the JavaScript safe-integer bound). The announced run counts travel as
/// JSON numbers, so a count above it would round silently in a downstream
/// client and misreport the run's own checkpoint metadata.
pub(crate) const MAXIMUM_JAVASCRIPT_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Runs are operator-driven and few; one page stays explicitly bounded.
pub(crate) const MAX_RUN_PAGE_SIZE: i64 = 100;
pub(crate) const DEFAULT_RUN_PAGE_SIZE: i64 = 25;

/// One entity ingestion-run surface to emit into an OpenAPI document.
pub(crate) struct IngestionOpenApiEntry<'a> {
    pub entity: &'a CompiledEntity,
    pub route: &'a CompiledRoute,
    pub access_profiles: OpenApiAccessProfiles<'a>,
}

/// Append the ingestion-run OpenAPI operations for every compiled entity that
/// exposes a `batch` or `import` route with configured batch bounds.
pub(crate) fn append_static_openapi(
    entities: &BTreeMap<String, CompiledEntity>,
    routes: &CompiledRouteInventory,
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
) {
    let entries = routes.routes.iter().map(|route| IngestionOpenApiEntry {
        entity: entities
            .get(&route.entity_id)
            .expect("compiled route refers to a compiled entity"),
        route,
        access_profiles: OpenApiAccessProfiles::All,
    });
    append_openapi(entries, paths, schemas);
}

/// Append ingestion-run OpenAPI operations and schemas for the supplied
/// compiled or caller-filtered entries.
pub(crate) fn append_openapi<'a>(
    entries: impl IntoIterator<Item = IngestionOpenApiEntry<'a>>,
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
) {
    let mut advertised = false;
    for entry in entries {
        if !matches!(entry.route.operation, Operation::Batch | Operation::Import) {
            continue;
        }
        let Some(batch) = entry.entity.batch.as_ref() else {
            continue;
        };
        let profile_ids: Vec<&str> = match entry.access_profiles {
            OpenApiAccessProfiles::All => entry
                .route
                .access_profiles
                .iter()
                .map(String::as_str)
                .collect(),
            OpenApiAccessProfiles::Selected(profile_id) => vec![profile_id],
        };
        if profile_ids.is_empty() {
            continue;
        }
        let through_batch = entry.route.operation == Operation::Batch;
        let any_requires_reason = through_batch
            && profile_ids
                .iter()
                .any(|id| entry.entity.access_profiles[*id].require_access_reason);
        let all_require_reason = through_batch
            && profile_ids
                .iter()
                .all(|id| entry.entity.access_profiles[*id].require_access_reason);
        let parameters = |mut parameters: Vec<Value>, supplies_target_reason| {
            if through_batch && (any_requires_reason || supplies_target_reason) {
                parameters.push(access_reason_parameter(all_require_reason));
            }
            parameters
        };
        let responses = |status, schema, operation: IngestionApiOperation| {
            ingestion_responses(
                status,
                schema,
                operation.problem_codes(),
                any_requires_reason,
            )
        };
        let input_schema_id =
            crate::artifacts::openapi_input_schema_id(&entry.entity.id, entry.route.operation);
        // The batch input schema is collected from the visible/compiled routes;
        // an import route is not emitted there, so its input schema is added here.
        if entry.route.operation == Operation::Import {
            let writable_fields: BTreeSet<String> = profile_ids
                .iter()
                .flat_map(|id| {
                    entry.entity.access_profiles[*id]
                        .writable_fields
                        .iter()
                        .cloned()
                })
                .collect();
            schemas.entry(input_schema_id.clone()).or_insert_with(|| {
                crate::artifacts::openapi_entity_input_schema(entry.entity, Some(&writable_fields))
            });
        }
        let (allow_create, allow_patch) = match entry.route.operation {
            Operation::Import => (true, false),
            _ => (
                profile_ids.iter().any(|id| {
                    entry.entity.access_profiles[*id]
                        .operations
                        .contains(&Operation::Create)
                }),
                profile_ids.iter().any(|id| {
                    entry.entity.access_profiles[*id]
                        .operations
                        .contains(&Operation::Patch)
                }),
            ),
        };
        let attach_access_profiles = |mut operation: Value| {
            let map = operation
                .as_object_mut()
                .expect("ingestion OpenAPI operation is an object");
            match entry.access_profiles {
                OpenApiAccessProfiles::All => {
                    map.insert(
                        "x-registry-accessProfiles".to_owned(),
                        json!(entry.route.access_profiles),
                    );
                }
                OpenApiAccessProfiles::Selected(profile) => {
                    map.insert("x-registry-accessProfile".to_owned(), json!(profile));
                }
            }
            operation
        };
        let root = format!("/v1/records/{}/ingestion-runs", entry.entity.route);
        let operation_id = |name: &str| format!("{}.ingestion.{name}", entry.entity.id);
        let methods = paths
            .entry(root.clone())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        methods.insert(
            "post".to_owned(),
            attach_access_profiles(json!({
                "operationId": operation_id("createRun"),
                "x-registry-record-type": entry.entity.id,
                "x-registry-operation": "ingestionCreateRun",
                "security": [{"bearerAuth": []}],
                "parameters": parameters(vec![access_profile_parameter()], false),
                "requestBody": {
                    "required": true,
                    "content": {"application/json": {"schema": create_run_schema()}}
                },
                "responses": responses(
                    "201",
                    create_run_answer(),
                    IngestionApiOperation::CreateRun,
                ),
            })),
        );
        methods.insert(
            "get".to_owned(),
            attach_access_profiles(json!({
                "operationId": operation_id("listRuns"),
                "x-registry-record-type": entry.entity.id,
                "x-registry-operation": "ingestionListRuns",
                "security": [{"bearerAuth": []}],
                "parameters": parameters(vec![
                    access_profile_parameter(),
                    json!({
                        "name": "limit",
                        "in": "query",
                        "required": false,
                        "description": "The bounded page size. The default and maximum are the run store's own.",
                        "schema": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": MAX_RUN_PAGE_SIZE,
                            "default": DEFAULT_RUN_PAGE_SIZE
                        }
                    }),
                    json!({
                        "name": "cursor",
                        "in": "query",
                        "required": false,
                        "description": "The keyset cursor: only runs ordered before this run id.",
                        "schema": {"type": "string", "format": "uuid"}
                    }),
                    json!({
                        "name": "status",
                        "in": "query",
                        "required": false,
                        "description": "Only runs in one status.",
                        "schema": {
                            "type": "string",
                            "enum": ["open", "complete", "cancelled", "blocked"]
                        }
                    }),
                    json!({
                        "name": "inputDigest",
                        "in": "query",
                        "required": false,
                        "description": "Only runs announced with this input digest.",
                        "schema": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
                    })
                ], false),
                "responses": responses(
                    "200",
                    list_runs_answer(),
                    IngestionApiOperation::ListRuns,
                ),
            })),
        );
        let run_path = paths
            .entry(format!("{root}/{{run_id}}"))
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        run_path.insert(
            "get".to_owned(),
            attach_access_profiles(json!({
                "operationId": operation_id("readRun"),
                "x-registry-record-type": entry.entity.id,
                "x-registry-operation": "ingestionReadRun",
                "security": [{"bearerAuth": []}],
                "parameters": parameters(vec![access_profile_parameter(), run_id_parameter()], false),
                "responses": responses(
                    "200",
                    run_answer(),
                    IngestionApiOperation::ReadRun,
                ),
            })),
        );
        let chunks_path = paths
            .entry(format!("{root}/{{run_id}}/chunks"))
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        chunks_path.insert(
            "post".to_owned(),
            attach_access_profiles(json!({
                "operationId": operation_id("submitChunk"),
                "x-registry-record-type": entry.entity.id,
                "x-registry-operation": "ingestionSubmitChunk",
                "security": [{"bearerAuth": []}],
                "x-registry-maximumItems": batch.maximum_items,
                "x-registry-maximumBytes": batch.maximum_bytes,
                "parameters": parameters(vec![access_profile_parameter(), run_id_parameter()], true),
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": submit_chunk_schema(
                                &input_schema_id,
                                batch,
                                allow_create,
                                allow_patch.then(|| {
                                    crate::artifacts::json_patch_array_schema(
                                        entry.entity,
                                        profile_ids.iter().copied(),
                                    )
                                    .0
                                }),
                            )
                        }
                    }
                },
                "responses": responses(
                    "200",
                    json!({
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["run", "receipt"],
                        "properties": {
                            "run": {"$ref": "#/components/schemas/IngestionRun"},
                            "receipt": {
                                "$ref": "#/components/schemas/IngestionChunkReceipt"
                            }
                        }
                    }),
                    IngestionApiOperation::SubmitChunk,
                ),
            })),
        );
        let cancel_path = paths
            .entry(format!("{root}/{{run_id}}/cancel"))
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        cancel_path.insert(
            "post".to_owned(),
            attach_access_profiles(json!({
                "operationId": operation_id("cancelRun"),
                "x-registry-record-type": entry.entity.id,
                "x-registry-operation": "ingestionCancelRun",
                "security": [{"bearerAuth": []}],
                "parameters": parameters(vec![access_profile_parameter(), run_id_parameter()], false),
                "responses": responses(
                    "200",
                    run_answer(),
                    IngestionApiOperation::CancelRun,
                ),
            })),
        );
        let receipt_path = paths
            .entry(format!("{root}/{{run_id}}/chunks/{{chunk_index}}/receipt"))
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("compiled OpenAPI paths are objects");
        receipt_path.insert(
            "get".to_owned(),
            attach_access_profiles(json!({
                "operationId": operation_id("chunkReceipt"),
                "x-registry-record-type": entry.entity.id,
                "x-registry-operation": "ingestionChunkReceipt",
                "security": [{"bearerAuth": []}],
                "parameters": parameters(vec![
                    access_profile_parameter(),
                    run_id_parameter(),
                    json!({
                        "name": "chunk_index",
                        "in": "path",
                        "required": true,
                        "schema": {"type": "integer", "minimum": 0}
                    })
                ], false),
                "responses": responses(
                    "200",
                    json!({"$ref": "#/components/schemas/IngestionChunkReceipt"}),
                    IngestionApiOperation::ChunkReceipt,
                ),
            })),
        );
        advertised = true;
    }
    if advertised {
        schemas.insert("IngestionRun".to_owned(), ingestion_run_schema());
        schemas.insert(
            "IngestionChunkReceipt".to_owned(),
            ingestion_chunk_receipt_schema(),
        );
    }
}

fn access_reason_parameter(required: bool) -> Value {
    json!({
        "name": "Registry-Access-Reason",
        "in": "header",
        "required": required,
        "description": "The access reason as unpadded base64url UTF-8. A Batch chunk also needs it to name a reference whose target grant requires a reason.",
        "schema": {"type": "string", "minLength": 1, "maxLength": 684, "pattern": "^[A-Za-z0-9_-]+$"}
    })
}

fn access_profile_parameter() -> Value {
    json!({
        "name": "accessProfile",
        "in": "query",
        "required": false,
        "description": "The access profile every ingestion operation re-authorizes under.",
        "schema": {"type": "string"}
    })
}

fn run_id_parameter() -> Value {
    json!({
        "name": "run_id",
        "in": "path",
        "required": true,
        "description": "The ingestion run the operation drives.",
        "schema": {"type": "string", "format": "uuid"}
    })
}

/// The create-run answer: the stored run under its id.
fn create_run_answer() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["run"],
        "properties": {"run": {"$ref": "#/components/schemas/IngestionRun"}}
    })
}

/// The read-run answer: the stored run under its id.
fn run_answer() -> Value {
    create_run_answer()
}

/// The list answer: one bounded, creator-scoped page with the keyset cursor.
fn list_runs_answer() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["runs", "hasMore", "nextCursor"],
        "properties": {
            "runs": {
                "type": "array",
                "items": {"$ref": "#/components/schemas/IngestionRun"}
            },
            "hasMore": {"type": "boolean"},
            "nextCursor": {"type": ["string", "null"], "format": "uuid"}
        }
    })
}

/// The success and problem responses of one ingestion operation. Only the
/// statuses the operation's closed vocabulary names are documented, and every
/// answer is caller-bound, so no response may be stored.
pub(crate) fn ingestion_responses(
    success_status: &str,
    success_schema: Value,
    problems: &[ProblemCode],
    requires_reason: bool,
) -> Value {
    let mut responses = Map::from_iter([(
        success_status.to_owned(),
        json!({
            "description": "The ingestion answer.",
            "headers": {
                "Cache-Control": {
                    "description": "Caller-dependent responses must not be stored.",
                    "schema": {"const": "no-store"}
                },
                "Vary": {
                    "description": "Responses vary by authorization and negotiated representation.",
                    "schema": {"type": "string"}
                }
            },
            "content": {"application/json": {"schema": success_schema}}
        }),
    )]);
    for status in [400u16, 401, 403, 404, 409, 410, 412, 415, 503] {
        let codes = problems
            .iter()
            .copied()
            .chain(requires_reason.then_some(ProblemCode::RequestAccessReasonRequired))
            .filter(|code| code.status() == status)
            .collect::<Vec<_>>();
        if codes.is_empty() {
            continue;
        }
        let examples = codes
            .iter()
            .map(|code| {
                (
                    code.code().to_owned(),
                    json!({"value": {
                        "type": crate::problem::type_uri(code.code()),
                        "title": code.title(),
                        "status": code.status(),
                        "detail": code.description(),
                        "code": code.code(),
                        "traceId": "11111111111111111111111111111111"
                    }}),
                )
            })
            .collect::<Map<_, _>>();
        let mut headers = json!({
            "traceparent": {
                "description": "Trace context for this problem response.",
                "schema": {"type": "string", "minLength": 55, "maxLength": 55}
            },
            "Cache-Control": {
                "description": "Caller-dependent responses must not be stored.",
                "schema": {"const": "no-store"}
            }
        });
        if status == 401 {
            headers["WWW-Authenticate"] = crate::artifacts::bearer_challenge_header();
        }
        responses.insert(
            status.to_string(),
            json!({
                "description": "Problem response",
                "headers": headers,
                "content": {
                    "application/problem+json": {
                        "schema": {"$ref": "#/components/schemas/Problem"},
                        "examples": examples
                    }
                }
            }),
        );
    }
    Value::Object(responses)
}

/// The create-run document the run is announced with.
fn create_run_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "operation", "profileId", "packageRevision", "schemaFingerprint", "inputDigest",
            "inputLength", "itemCount", "chunkCount", "chunkAlgorithmVersion"
        ],
        "properties": {
            "operation": {"type": "string", "enum": ["create", "patch"]},
            "profileId": {"type": "string", "minLength": 1},
            "packageRevision": {"type": "string", "minLength": 1},
            "schemaFingerprint": {"type": "string", "minLength": 1},
            "inputDigest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "inputLength": {"type": "integer", "minimum": 1, "maximum": MAXIMUM_JAVASCRIPT_SAFE_INTEGER},
            "itemCount": {"type": "integer", "minimum": 1, "maximum": MAXIMUM_JAVASCRIPT_SAFE_INTEGER},
            "chunkCount": {"type": "integer", "minimum": 1, "maximum": MAXIMUM_JAVASCRIPT_SAFE_INTEGER},
            "chunkAlgorithmVersion": {"const": crate::data::RUN_CHUNK_ALGORITHM_VERSION}
        }
    })
}

/// The chunk-submission document: the items of the compiled batch operation
/// and the digests that bind the chunk to the announced input. The item
/// count bound is the compiled batch maximum, the same ceiling the ordinary
/// batch route enforces.
/// The chunk body: the batch item shapes the selected grant admits, each
/// create item's data drawn from the grant's input schema.
fn submit_chunk_schema(
    input_schema_id: &str,
    batch: &BatchSource,
    allow_create: bool,
    patch_schema: Option<Value>,
) -> Value {
    let items = crate::artifacts::openapi_batch_items_schema(
        json!({"$ref": format!("#/components/schemas/{input_schema_id}")}),
        batch.maximum_items,
        allow_create,
        patch_schema,
    );
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["chunkIndex", "items", "digest", "prefixDigest"],
        "properties": {
            "chunkIndex": {"type": "integer", "minimum": 0},
            "items": items,
            "digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "prefixDigest": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
        }
    })
}

/// The operational, value-free view of one ingestion run.
fn ingestion_run_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "runId", "status", "blockedReason", "recordType", "operation", "profileId",
            "packageRevision", "schemaFingerprint", "inputDigest", "inputLength", "itemCount",
            "chunkCount", "chunkAlgorithmVersion", "maximumItems", "maximumBytes",
            "nextChunkIndex", "committedItems", "committedPrefixDigest", "lastAttempt",
            "createdAt", "updatedAt", "complete"
        ],
        "properties": {
            "runId": {"type": "string", "format": "uuid"},
            "status": {"type": "string", "enum": ["open", "complete", "cancelled", "blocked"]},
            "blockedReason": {
                "oneOf": [
                    {"type": "null"},
                    {"type": "string", "enum": ["activePackageChanged", "importAuthorityClosed"]}
                ]
            },
            "recordType": {"type": "string"},
            "operation": {"type": "string", "enum": ["create", "patch"]},
            "profileId": {"type": "string"},
            "packageRevision": {"type": "string"},
            "schemaFingerprint": {"type": "string"},
            "inputDigest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "inputLength": {"type": "integer", "minimum": 1},
            "itemCount": {"type": "integer", "minimum": 1},
            "chunkCount": {"type": "integer", "minimum": 1},
            "chunkAlgorithmVersion": {"const": crate::data::RUN_CHUNK_ALGORITHM_VERSION},
            "maximumItems": {"type": "integer", "minimum": 1},
            "maximumBytes": {"type": "integer", "minimum": 1},
            "nextChunkIndex": {"type": "integer", "minimum": 0},
            "committedItems": {"type": "integer", "minimum": 0},
            "committedPrefixDigest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "lastAttempt": {
                "oneOf": [
                    {"type": "null"},
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["outcome", "chunkIndex"],
                        "properties": {
                            "outcome": {
                                "type": "string",
                                "enum": [
                                    "committed", "replayed", "invalidItem", "refused",
                                    "bindingChanged", "importAuthorityClosed",
                                    "chunkMismatch", "runNotOpen", "unavailable"
                                ]
                            },
                            "chunkIndex": {"type": ["integer", "null"], "minimum": 0}
                        }
                    }
                ]
            },
            "createdAt": {"type": "string", "format": "date-time"},
            "updatedAt": {"type": "string", "format": "date-time"},
            "complete": {"type": "boolean"}
        }
    })
}

/// The stored answer of one committed chunk, held until the record history it
/// describes is erased.
pub(crate) fn ingestion_chunk_receipt_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["chunkIndex", "digest", "replayed", "erased", "batch"],
        "properties": {
            "chunkIndex": {"type": "integer", "minimum": 0},
            "digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            "replayed": {"type": "boolean"},
            "erased": {"const": false},
            "batch": crate::artifacts::batch_response_schema(
                json!({"type": "object"}),
                crate::compiler::MAX_BATCH_ITEMS,
                true,
                true,
            )
        }
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::{BTreeMap, BTreeSet};

    use serde_json::{json, Map, Value};

    use crate::compiler::{compile_project, CompileProfile, IngestionApiOperation};
    use crate::contract::parse_project_json;
    use crate::model::CompiledRegistry;

    pub(crate) fn profile_spec(
        default: bool,
        operations: &[&str],
        readable: &[&str],
        writable: &[&str],
        require_reason: bool,
    ) -> Value {
        let mut grant = json!({
            "recordType": "entry",
            "operations": operations,
            "rowBoundaries": "unrestricted"
        });
        if !readable.is_empty() {
            grant["readableFields"] = json!(readable);
        }
        if !writable.is_empty() {
            grant["writableFields"] = json!(writable);
        }
        json!({
            "default": default,
            "principalClaim": "sub",
            "requiredScopes": ["records:write"],
            "requireAccessReason": require_reason,
            "permissions": {"records": [grant]}
        })
    }

    pub(crate) fn compile_entry_project(
        batch: Option<(u16, u32)>,
        fields: &[(&str, bool)],
        profiles: impl IntoIterator<Item = (&'static str, Value)>,
    ) -> CompiledRegistry {
        let mut entity = json!({
            "primaryDataset": "entries", "route": "entries",
            "mutationMode": "mutable", "classification": "internal",
            "fields": fields.iter().map(|(id, required)| json!({
                "id": id, "type": "string", "maximumLength": 128,
                "required": required, "classification": "internal"
            })).collect::<Vec<_>>()
        });
        if let Some((maximum_items, maximum_bytes)) = batch {
            entity["batch"] = json!({"maximumItems": maximum_items, "maximumBytes": maximum_bytes});
        }
        let access_profiles: Map<String, Value> = profiles
            .into_iter()
            .map(|(id, spec)| (id.to_owned(), spec))
            .collect();
        let source = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "ingestion-openapi-fixture", "version": "1",
                "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"
            },
            "datasets": {"entries": {}},
            "recordTypes": {"entry": entity},
            "accessProfiles": access_profiles
        });
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        compile_project(&project, &[], CompileProfile::Authoring).unwrap()
    }

    pub(crate) fn static_openapi(registry: &CompiledRegistry) -> Value {
        let bytes = &registry
            .artifacts()
            .get("generated/openapi.json")
            .expect("compiled registry produces generated/openapi.json")
            .bytes;
        serde_json::from_slice(bytes).expect("compiled OpenAPI is valid JSON")
    }

    #[cfg(feature = "runtime")]
    pub(crate) fn ingestion_paths(document: &Value) -> Map<String, Value> {
        document["paths"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(path, _)| path.contains("/ingestion-runs"))
            .map(|(path, item)| (path.clone(), item.clone()))
            .collect()
    }

    pub(crate) fn ingestion_operations(document: &Value) -> Vec<(&str, &str, &Value)> {
        document["paths"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(path, _)| path.contains("/ingestion-runs"))
            .flat_map(|(path, methods)| {
                methods
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(move |(method, op)| (path.as_str(), method.as_str(), op))
            })
            .collect()
    }

    pub(crate) fn chunk_item_one_of(submit_operation: &Value) -> &[Value] {
        submit_operation["requestBody"]["content"]["application/json"]["schema"]["properties"]
            ["items"]["items"]["oneOf"]
            .as_array()
            .expect("chunk items oneOf")
    }

    pub(crate) fn assert_ingestion_routes(
        document: &Value,
        route: &str,
        entity_id: &str,
        expected_profiles: &[&str],
    ) {
        let root = format!("/v1/records/{route}/ingestion-runs");
        let expected: BTreeMap<(String, String), (String, String)> = [
            ("", "post", "createRun", IngestionApiOperation::CreateRun),
            ("", "get", "listRuns", IngestionApiOperation::ListRuns),
            (
                "/{run_id}",
                "get",
                "readRun",
                IngestionApiOperation::ReadRun,
            ),
            (
                "/{run_id}/chunks",
                "post",
                "submitChunk",
                IngestionApiOperation::SubmitChunk,
            ),
            (
                "/{run_id}/cancel",
                "post",
                "cancelRun",
                IngestionApiOperation::CancelRun,
            ),
            (
                "/{run_id}/chunks/{chunk_index}/receipt",
                "get",
                "chunkReceipt",
                IngestionApiOperation::ChunkReceipt,
            ),
        ]
        .into_iter()
        .map(|(tail, method, suffix, op)| {
            (
                (format!("{root}{tail}"), method.to_owned()),
                (
                    format!("{entity_id}.ingestion.{suffix}"),
                    op.openapi_marker().to_owned(),
                ),
            )
        })
        .collect();

        let ops = ingestion_operations(document);
        let actual: BTreeMap<(String, String), (String, String)> = ops
            .iter()
            .map(|(path, method, op)| {
                (
                    ((*path).to_owned(), (*method).to_owned()),
                    (
                        op["operationId"].as_str().unwrap().to_owned(),
                        op["x-registry-operation"].as_str().unwrap().to_owned(),
                    ),
                )
            })
            .collect();
        assert_eq!(actual, expected);

        for (_, _, op) in ops {
            assert_eq!(op["security"], json!([{"bearerAuth": []}]));
            assert_eq!(op["x-registry-record-type"], entity_id);
            assert_eq!(op["x-registry-accessProfiles"], json!(expected_profiles));
            assert!(op.get("x-registry-accessProfile").is_none());
        }
    }

    pub(crate) fn assert_closed_schema_refs(document: &Value) {
        fn collect_refs(value: &Value, refs: &mut BTreeSet<String>) {
            match value {
                Value::Object(map) => {
                    if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                        refs.insert(reference.to_owned());
                    }
                    map.values().for_each(|child| collect_refs(child, refs));
                }
                Value::Array(items) => items.iter().for_each(|item| collect_refs(item, refs)),
                _ => {}
            }
        }
        let schemas = document["components"]["schemas"].as_object().unwrap();
        let mut refs = BTreeSet::new();
        collect_refs(document, &mut refs);
        for reference in refs {
            let name = reference
                .strip_prefix("#/components/schemas/")
                .unwrap_or_else(|| panic!("unexpected non-component ref: {reference}"));
            assert!(
                schemas.contains_key(name),
                "unresolved $ref {reference} in components.schemas"
            );
        }
    }

    pub(crate) fn reason_header(operation: &Value) -> Option<(&str, bool)> {
        operation["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|parameter| parameter["name"] == "Registry-Access-Reason")
            .map(|p| (p["in"].as_str().unwrap(), p["required"].as_bool().unwrap()))
    }

    pub(crate) fn has_reason_problem(operation: &Value) -> bool {
        operation["responses"]["400"]["content"]["application/problem+json"]["examples"]
            .get("request.access-reason-required")
            .is_some()
    }

    #[cfg(feature = "runtime")]
    pub(crate) fn normalize_runtime_access_profile(
        paths: &Map<String, Value>,
    ) -> Map<String, Value> {
        paths
            .iter()
            .map(|(path, methods)| {
                let normalized = methods
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(method, op)| {
                        let mut op = op.clone();
                        let map = op.as_object_mut().unwrap();
                        let profile = map
                            .remove("x-registry-accessProfile")
                            .expect("runtime operation carries x-registry-accessProfile");
                        map.insert("x-registry-accessProfiles".to_owned(), json!([profile]));
                        (method.clone(), op)
                    })
                    .collect();
                (path.clone(), Value::Object(normalized))
            })
            .collect()
    }

    pub(crate) fn assert_schemas_present_and_equal(
        expected_schemas: &Map<String, Value>,
        actual_schemas: &Map<String, Value>,
        schema_ids: &[&str],
    ) {
        for schema_id in schema_ids {
            let expected = expected_schemas
                .get(*schema_id)
                .unwrap_or_else(|| panic!("expected schema map missing {schema_id}"));
            let actual = actual_schemas
                .get(*schema_id)
                .unwrap_or_else(|| panic!("actual schema map missing {schema_id}"));
            assert_eq!(actual, expected, "schema {schema_id} mismatch");
        }
    }

    #[test]
    #[should_panic(expected = "expected schema map missing MissingSchema")]
    fn schema_parity_helper_rejects_two_missing_schemas() {
        let empty = Map::new();
        assert_schemas_present_and_equal(&empty, &empty, &["MissingSchema"]);
    }
}
