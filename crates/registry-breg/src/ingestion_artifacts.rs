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
            OpenApiAccessProfiles::Admitted(profiles) => entry
                .route
                .access_profiles
                .iter()
                .filter(|id| profiles.iter().any(|profile| profile == *id))
                .map(String::as_str)
                .collect(),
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
        // An `import` grant creates past the mutation policy.
        let chunk_may_require_proposal = through_batch
            && crate::artifacts::batch_item_may_require_proposal(
                entry.entity,
                profile_ids.iter().copied(),
            );
        let responses = |status, schema, operation: IngestionApiOperation| {
            ingestion_responses(
                status,
                schema,
                operation.problem_codes(),
                any_requires_reason,
                operation == IngestionApiOperation::SubmitChunk && chunk_may_require_proposal,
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
                OpenApiAccessProfiles::All | OpenApiAccessProfiles::Admitted(_) => {
                    map.insert("x-registry-accessProfiles".to_owned(), json!(profile_ids));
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
    may_require_proposal: bool,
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
            .chain(may_require_proposal.then_some(ProblemCode::MutationProposalRequired))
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
                    json!({"value": crate::artifacts::problem_example(
                        &status.to_string(),
                        code.code(),
                        code.description(),
                    )}),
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
        compile_governed_entry_project(batch, fields, &[], profiles)
    }

    /// The entry project whose mutation policy sends `governed` operations to
    /// a Proposal.
    pub(crate) fn compile_governed_entry_project(
        batch: Option<(u16, u32)>,
        fields: &[(&str, bool)],
        governed: &[&str],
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
        if !governed.is_empty() {
            entity["mutationPolicy"] = governed
                .iter()
                .map(|operation| ((*operation).to_owned(), json!("proposal-required")))
                .collect::<Map<_, _>>()
                .into();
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

#[cfg(test)]
mod tests {
    use super::test_support::{
        assert_ingestion_routes, chunk_item_one_of, compile_entry_project,
        compile_governed_entry_project, has_reason_problem, ingestion_operations, profile_spec,
        reason_header,
    };
    use super::*;
    use crate::model::CompiledRegistry;

    fn emit_entry(
        registry: &CompiledRegistry,
        operation: Operation,
        access_profiles: OpenApiAccessProfiles<'_>,
    ) -> Value {
        let entity = &registry.entities()["entry"];
        let route = registry
            .routes()
            .routes
            .iter()
            .find(|route| route.entity_id == "entry" && route.operation == operation)
            .expect("compiled entry route");
        let (mut paths, mut schemas) = (Map::new(), Map::new());
        append_openapi(
            [IngestionOpenApiEntry {
                entity,
                route,
                access_profiles,
            }],
            &mut paths,
            &mut schemas,
        );
        json!({"paths": paths, "components": {"schemas": schemas}})
    }

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn assert_no_statement_headers(operation: &Value) {
        for parameter in operation["parameters"].as_array().unwrap() {
            let name = parameter["name"].as_str().unwrap();
            assert!(
                !matches!(
                    name,
                    "Registry-Acting-For"
                        | "Registry-Acting-For-Actor"
                        | "Registry-Run-Id"
                        | "Registry-Run-Step"
                        | "Registry-Run-Attempt"
                ),
                "ingestion operation must not advertise {name}"
            );
        }
    }

    #[test]
    fn a_chunk_documents_the_proposal_refusal_only_for_governed_items_its_profile_may_send() {
        let governed = |profiles: Vec<(&'static str, Value)>| {
            compile_governed_entry_project(
                Some((4, 8192)),
                &[("label", true)],
                &["create"],
                profiles,
            )
        };
        let profile = |default: bool, operations: &[&str]| {
            profile_spec(default, operations, &["label"], &["label"], false)
        };
        let batches = governed(vec![
            ("creator", profile(true, &["create", "get", "batch"])),
            ("patcher", profile(false, &["patch", "get", "batch"])),
        ]);
        let imports = governed(vec![("importer", profile(true, &["get", "import"]))]);
        let documents = |registry: &CompiledRegistry, operation: Operation, profile: &str| {
            let admitted = owned(&[profile]);
            let document = emit_entry(
                registry,
                operation,
                OpenApiAccessProfiles::Admitted(&admitted),
            );
            ingestion_operations(&document)
                .into_iter()
                .filter_map(|(_, _, op)| {
                    let example = &op["responses"]["409"]["content"]["application/problem+json"]
                        ["examples"]["mutation.proposal-required"]["value"];
                    (!example.is_null()).then(|| {
                        assert_eq!(example["actions"], json!(["action-a"]));
                        op["x-registry-operation"].as_str().unwrap().to_owned()
                    })
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            documents(&batches, Operation::Batch, "creator"),
            ["ingestionSubmitChunk"]
        );
        assert!(documents(&batches, Operation::Batch, "patcher").is_empty());
        // An import grant creates past the policy.
        assert!(documents(&imports, Operation::Import, "importer").is_empty());
    }

    #[test]
    fn admitted_batch_subset_narrows_profiles_reason_flags_operations_and_omits_statement_headers()
    {
        let registry = compile_entry_project(
            Some((4, 8192)),
            &[("label", true), ("note", false), ("extra", false)],
            [
                (
                    "creator-plain",
                    profile_spec(
                        true,
                        &["create", "get", "batch"],
                        &["label"],
                        &["label"],
                        false,
                    ),
                ),
                (
                    "creator-reason",
                    profile_spec(false, &["create", "batch"], &[], &["label", "note"], true),
                ),
                (
                    "patcher-plain",
                    profile_spec(
                        false,
                        &["patch", "get", "batch"],
                        &["label", "note"],
                        &["note"],
                        false,
                    ),
                ),
                (
                    "patcher-reason",
                    profile_spec(
                        false,
                        &["patch", "get", "batch"],
                        &["label", "note", "extra"],
                        &["extra"],
                        true,
                    ),
                ),
                (
                    "reader",
                    profile_spec(false, &["get", "list"], &["label"], &[], true),
                ),
            ],
        );

        // 1. Plain subset: neither admitted profile requires a reason even though unadmitted ones do.
        let plain_admitted = owned(&["patcher-plain", "creator-plain"]);
        let plain_doc = emit_entry(
            &registry,
            Operation::Batch,
            OpenApiAccessProfiles::Admitted(&plain_admitted),
        );
        assert_ingestion_routes(
            &plain_doc,
            "entries",
            "entry",
            &["creator-plain", "patcher-plain"],
        );
        for (_, _, op) in ingestion_operations(&plain_doc) {
            let is_chunk = op["x-registry-operation"] == "ingestionSubmitChunk";
            assert_eq!(reason_header(op), is_chunk.then_some(("header", false)));
            assert!(!has_reason_problem(op));
            assert_no_statement_headers(op);
        }
        let plain_submit =
            &plain_doc["paths"]["/v1/records/entries/ingestion-runs/{run_id}/chunks"]["post"];
        let plain_items = chunk_item_one_of(plain_submit);
        assert_eq!(plain_items.len(), 2);
        assert_eq!(plain_items[0]["properties"]["operation"]["const"], "create");
        assert_eq!(plain_items[1]["properties"]["operation"]["const"], "patch");
        let add_branch = &plain_items[1]["properties"]["patch"]["items"]["oneOf"][0];
        assert_eq!(add_branch["properties"]["op"]["const"], "add");
        assert_eq!(
            add_branch["properties"]["path"]["enum"],
            json!(["/data/note"])
        );

        // 2. Mixed-reason, create-only subset: optional reason header + 400 problem, no patch shape.
        let mixed_admitted = owned(&["creator-plain", "creator-reason"]);
        let mixed_doc = emit_entry(
            &registry,
            Operation::Batch,
            OpenApiAccessProfiles::Admitted(&mixed_admitted),
        );
        assert_ingestion_routes(
            &mixed_doc,
            "entries",
            "entry",
            &["creator-plain", "creator-reason"],
        );
        for (_, _, op) in ingestion_operations(&mixed_doc) {
            assert_eq!(reason_header(op), Some(("header", false)));
            assert!(has_reason_problem(op));
            assert_no_statement_headers(op);
        }
        let mixed_submit =
            &mixed_doc["paths"]["/v1/records/entries/ingestion-runs/{run_id}/chunks"]["post"];
        let mixed_items = chunk_item_one_of(mixed_submit);
        assert_eq!(mixed_items.len(), 1);
        assert_eq!(mixed_items[0]["properties"]["operation"]["const"], "create");

        // 3. All-reason subset: required reason header + 400 problem on every ingestion operation.
        let reason_admitted = owned(&["creator-reason", "patcher-reason"]);
        let reason_doc = emit_entry(
            &registry,
            Operation::Batch,
            OpenApiAccessProfiles::Admitted(&reason_admitted),
        );
        assert_ingestion_routes(
            &reason_doc,
            "entries",
            "entry",
            &["creator-reason", "patcher-reason"],
        );
        for (_, _, op) in ingestion_operations(&reason_doc) {
            assert_eq!(reason_header(op), Some(("header", true)));
            assert!(has_reason_problem(op));
            assert_no_statement_headers(op);
        }

        // 4. Non-route and unknown profiles are excluded without widening access or reason flags.
        let filtered_admitted = owned(&["patcher-plain", "reader", "unknown"]);
        let filtered_doc = emit_entry(
            &registry,
            Operation::Batch,
            OpenApiAccessProfiles::Admitted(&filtered_admitted),
        );
        assert_ingestion_routes(&filtered_doc, "entries", "entry", &["patcher-plain"]);
        for (_, _, op) in ingestion_operations(&filtered_doc) {
            let is_chunk = op["x-registry-operation"] == "ingestionSubmitChunk";
            assert_eq!(reason_header(op), is_chunk.then_some(("header", false)));
            assert!(!has_reason_problem(op));
            assert_no_statement_headers(op);
        }
        let filtered_submit =
            &filtered_doc["paths"]["/v1/records/entries/ingestion-runs/{run_id}/chunks"]["post"];
        let filtered_items = chunk_item_one_of(filtered_submit);
        assert_eq!(filtered_items.len(), 1);
        assert_eq!(
            filtered_items[0]["properties"]["operation"]["const"],
            "patch"
        );

        // 5. Empty or disjoint admitted sets advertise neither routes nor ingestion schemas.
        for excluded in [owned(&[]), owned(&["reader", "unknown"])] {
            let empty_doc = emit_entry(
                &registry,
                Operation::Batch,
                OpenApiAccessProfiles::Admitted(&excluded),
            );
            assert!(empty_doc["paths"].as_object().unwrap().is_empty());
            assert!(empty_doc["components"]["schemas"]
                .as_object()
                .unwrap()
                .is_empty());
        }
    }

    #[test]
    fn admitted_import_subset_narrows_writable_fields_and_profiles() {
        let registry = compile_entry_project(
            Some((5, 8192)),
            &[("label", true), ("note", false), ("extra", false)],
            [
                (
                    "loader-a",
                    profile_spec(true, &["import"], &[], &["label"], false),
                ),
                (
                    "loader-b",
                    profile_spec(false, &["import"], &[], &["label", "note"], false),
                ),
                (
                    "loader-c",
                    profile_spec(false, &["import"], &[], &["label", "extra"], false),
                ),
            ],
        );

        let admitted = owned(&["loader-b", "loader-a"]);
        let doc = emit_entry(
            &registry,
            Operation::Import,
            OpenApiAccessProfiles::Admitted(&admitted),
        );
        assert_ingestion_routes(&doc, "entries", "entry", &["loader-a", "loader-b"]);
        for (_, _, op) in ingestion_operations(&doc) {
            assert_eq!(reason_header(op), None);
            assert!(!has_reason_problem(op));
            assert_no_statement_headers(op);
        }
        let props: BTreeSet<&str> = doc["components"]["schemas"]["entry-import-input"]
            ["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(props, BTreeSet::from(["label", "note"]));
    }

    #[test]
    fn selected_profile_retains_singular_extension_without_statement_headers() {
        let registry = compile_entry_project(
            Some((4, 8192)),
            &[("label", true), ("note", false)],
            [
                (
                    "creator-reason",
                    profile_spec(true, &["create", "batch"], &[], &["label"], true),
                ),
                (
                    "patcher-plain",
                    profile_spec(
                        false,
                        &["patch", "get", "batch"],
                        &["label", "note"],
                        &["note"],
                        false,
                    ),
                ),
            ],
        );

        let doc = emit_entry(
            &registry,
            Operation::Batch,
            OpenApiAccessProfiles::Selected("creator-reason"),
        );
        let ops = ingestion_operations(&doc);
        assert_eq!(ops.len(), 6);
        for (_, _, op) in ops {
            assert_eq!(op["x-registry-accessProfile"], "creator-reason");
            assert!(op.get("x-registry-accessProfiles").is_none());
            assert_eq!(reason_header(op), Some(("header", true)));
            assert!(has_reason_problem(op));
            assert_no_statement_headers(op);
        }
        let submit = &doc["paths"]["/v1/records/entries/ingestion-runs/{run_id}/chunks"]["post"];
        let items = chunk_item_one_of(submit);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["properties"]["operation"]["const"], "create");
    }
}
