// SPDX-License-Identifier: Apache-2.0
//! Deterministic OpenAPI contract for the fixed Discovery HTTP surface.

use std::marker::PhantomData;

use serde_json::{json, Map, Value};

use crate::model::{
    CatalogDatasetRef, DataServiceRecord, EvidenceTypeResolveRequest, EvidenceTypeResolveResponse,
    PublicOperation, ResolvedAlternative, ServiceRecord, ServiceSearchResponse,
    MAXIMUM_EVIDENCE_TYPES_PER_ALTERNATIVE, MAXIMUM_FILTER_VALUES, MAXIMUM_IDENTIFIER_CHARACTERS,
    MAXIMUM_LANGUAGE_TAG_CHARACTERS, MAXIMUM_OPERATIONS_PER_SERVICE, MAXIMUM_ORIGINS,
    MAXIMUM_QUERY_BYTES, MAXIMUM_QUERY_VALUE_CHARACTERS, MAXIMUM_RESULT_ALTERNATIVES,
    MAXIMUM_RESULT_RECORDS, MAXIMUM_SERVICES, MAXIMUM_TEXT_CHARACTERS, MAXIMUM_VALUES_PER_FIELD,
    MINIMUM_HTTP_RESPONSE_BYTES,
};
use crate::query::{CatalogResponse, OperationsResponse, ParticipantRecord, ParticipantsResponse};

pub const HEALTH_ROUTE: &str = "/health";
pub const READY_ROUTE: &str = "/ready";
pub const OPENAPI_ROUTE: &str = "/openapi.json";
pub const SERVICES_ROUTE: &str = "/v1/services";
pub const CATALOG_ROUTE: &str = "/v1/catalog";
pub const DCAT_ROUTE: &str = "/v1/catalog.jsonld";
pub const PARTICIPANTS_ROUTE: &str = "/v1/participants";
pub const OPERATIONS_ROUTE: &str = "/v1/operations";
pub const EVIDENCE_TYPES_ROUTE: &str = "/v1/evidence-types/resolve";
pub const OPENAPI_BYTES: &[u8] = include_bytes!("../openapi.json");
const _: () = assert!(OPENAPI_BYTES.len() <= MINIMUM_HTTP_RESPONSE_BYTES);

const JSON: &str = "application/json";
pub(crate) const JSON_LD: &str = "application/ld+json";
pub(crate) const OPENAPI_JSON: &str = "application/vnd.oai.openapi+json;version=3.1";
const PROBLEM_JSON: &str = "application/problem+json";
const DIGEST_LENGTH: usize = 71;
const DIGEST_PATTERN: &str = "^sha256:[0-9a-f]{64}$";
const IDENTIFIER_PATTERN: &str =
    "^[^\\s\\u0000-\\u001f\\u007f](?:[^\\u0000-\\u001f\\u007f]*[^\\s\\u0000-\\u001f\\u007f])?$";
const PUBLIC_URL_PATTERN: &str =
    "^(?:https://[^\\s\\u0000-\\u001f\\u007f-\\u009f/?#@]+|http://(?:localhost|127\\.0\\.0\\.1|\\[::1\\])(?::[0-9]+)?)(?!.*//)(?:/[^\\s\\u0000-\\u001f\\u007f-\\u009f?#]*)?$";
const TEXT_PATTERN: &str = "^[^\\u0000-\\u001f\\u007f-\\u009f]+$";
const LANGUAGE_TAG_PATTERN: &str = "^[A-Za-z0-9-]+$";
const URI_IDENTIFIER_PATTERN: &str = "^[A-Za-z][A-Za-z0-9+.-]*:";
pub(crate) const PROBLEM_CONTRACTS: [(&str, &str, u16, &str, &str); 4] = [
    (
        "https://id.registrystack.org/problems/registry-discovery/invalid-request",
        "Invalid request",
        400,
        "request.invalid",
        "The Discovery request is invalid.",
    ),
    (
        "https://id.registrystack.org/problems/registry-discovery/not-found",
        "Not found",
        404,
        "request.not-found",
        "The requested Discovery resource was not found.",
    ),
    (
        "https://id.registrystack.org/problems/registry-discovery/result-bound-exceeded",
        "Result bound exceeded",
        422,
        "request.result-bound-exceeded",
        "The complete Discovery result exceeds its configured bound.",
    ),
    (
        "https://id.registrystack.org/problems/registry-discovery/unavailable",
        "Unavailable",
        503,
        "service.unavailable",
        "Registry Discovery is temporarily unavailable.",
    ),
];

trait WireSchema {
    const NAME: &'static str;

    fn schema() -> Value;
}

struct SchemaRef<T>(PhantomData<T>);

impl<T: WireSchema> SchemaRef<T> {
    fn value() -> Value {
        json!({"$ref": format!("#/components/schemas/{}", T::NAME)})
    }
}

impl WireSchema for EvidenceTypeResolveRequest {
    const NAME: &'static str = "EvidenceTypeResolveRequest";

    fn schema() -> Value {
        object_schema(
            &["requirementId"],
            &[
                ("requirementId", uri_identifier_schema()),
                ("jurisdiction", uri_identifier_schema()),
            ],
        )
    }
}

impl WireSchema for ResolvedAlternative {
    const NAME: &'static str = "ResolvedAlternative";

    fn schema() -> Value {
        object_schema(
            &[
                "evidenceTypeListId",
                "evidenceTypeIds",
                "mappingId",
                "mappingAuthorityId",
            ],
            &[
                ("evidenceTypeListId", uri_identifier_schema()),
                (
                    "evidenceTypeIds",
                    bounded_array_schema(
                        uri_identifier_schema(),
                        1,
                        MAXIMUM_EVIDENCE_TYPES_PER_ALTERNATIVE,
                        true,
                    ),
                ),
                ("mappingId", uri_identifier_schema()),
                ("mappingAuthorityId", uri_identifier_schema()),
            ],
        )
    }
}

impl WireSchema for EvidenceTypeResolveResponse {
    const NAME: &'static str = "EvidenceTypeResolveResponse";

    fn schema() -> Value {
        object_schema(
            &["requirementId", "mappingRevision", "alternatives"],
            &[
                ("requirementId", uri_identifier_schema()),
                ("jurisdiction", uri_identifier_schema()),
                ("mappingRevision", digest_schema()),
                (
                    "alternatives",
                    bounded_array_schema(
                        SchemaRef::<ResolvedAlternative>::value(),
                        0,
                        MAXIMUM_RESULT_ALTERNATIVES,
                        false,
                    ),
                ),
            ],
        )
    }
}

impl WireSchema for ServiceRecord {
    const NAME: &'static str = "ServiceRecord";

    fn schema() -> Value {
        object_schema(
            &[
                "recordId",
                "bindingId",
                "serviceId",
                "serviceKind",
                "title",
                "description",
                "endpointUrl",
                "jurisdictions",
                "conformsTo",
                "evidenceTypeIds",
                "semanticClassIds",
                "operationFamilyIds",
                "originId",
                "originUrl",
                "originContentDigest",
                "originFetchedAt",
            ],
            &[
                ("recordId", identifier_schema()),
                ("bindingId", uri_identifier_schema()),
                ("serviceId", uri_identifier_schema()),
                (
                    "serviceKind",
                    json!({"type": "string", "enum": ["evidence"]}),
                ),
                ("title", text_schema()),
                ("description", text_schema()),
                ("endpointUrl", public_url_schema()),
                ("publisherId", uri_identifier_schema()),
                ("operatorId", uri_identifier_schema()),
                ("registryAuthorityId", uri_identifier_schema()),
                ("legalIssuerId", uri_identifier_schema()),
                ("technicalProviderId", uri_identifier_schema()),
                ("jurisdictions", service_identifier_list_schema(1)),
                ("conformsTo", service_identifier_list_schema(1)),
                ("evidenceTypeIds", service_identifier_list_schema(0)),
                (
                    "semanticClassIds",
                    bounded_array_schema(uri_identifier_schema(), 0, 0, true),
                ),
                (
                    "operationFamilyIds",
                    bounded_array_schema(uri_identifier_schema(), 0, 0, true),
                ),
                ("originId", identifier_schema()),
                ("originUrl", public_url_schema()),
                ("originContentDigest", digest_schema()),
                ("originFetchedAt", timestamp_schema()),
            ],
        )
    }
}

impl WireSchema for CatalogDatasetRef {
    const NAME: &'static str = "CatalogDatasetRef";

    fn schema() -> Value {
        object_schema(
            &["id"],
            &[
                ("id", uri_identifier_schema()),
                ("title", text_schema()),
                ("titleLanguage", language_tag_schema()),
            ],
        )
    }
}

impl WireSchema for DataServiceRecord {
    const NAME: &'static str = "DataServiceRecord";

    fn schema() -> Value {
        object_schema(
            &[
                "recordId",
                "serviceId",
                "serviceKind",
                "title",
                "conformsTo",
                "originId",
                "originUrl",
                "originContentDigest",
                "originFetchedAt",
            ],
            &[
                ("recordId", identifier_schema()),
                ("serviceId", uri_identifier_schema()),
                (
                    "serviceKind",
                    json!({"type": "string", "enum": ["data-service", "dsp-connector"]}),
                ),
                ("title", text_schema()),
                ("titleLanguage", language_tag_schema()),
                ("description", text_schema()),
                ("descriptionLanguage", language_tag_schema()),
                ("publisher", text_schema()),
                ("publisherId", uri_identifier_schema()),
                ("publisherLanguage", language_tag_schema()),
                ("participantId", identifier_schema()),
                ("endpointUrl", public_url_schema()),
                ("endpointDescription", public_url_schema()),
                ("conformsTo", service_identifier_list_schema(0)),
                (
                    "servesDatasets",
                    bounded_array_schema(
                        SchemaRef::<CatalogDatasetRef>::value(),
                        1,
                        MAXIMUM_VALUES_PER_FIELD,
                        true,
                    ),
                ),
                ("originId", identifier_schema()),
                ("originUrl", public_url_schema()),
                ("originContentDigest", digest_schema()),
                ("originFetchedAt", timestamp_schema()),
            ],
        )
    }
}

impl WireSchema for ServiceSearchResponse {
    const NAME: &'static str = "ServiceSearchResponse";

    fn schema() -> Value {
        object_schema(
            &["catalogRevision", "items"],
            &[
                ("catalogRevision", digest_schema()),
                (
                    "items",
                    bounded_array_schema(
                        SchemaRef::<ServiceRecord>::value(),
                        0,
                        MAXIMUM_RESULT_RECORDS,
                        false,
                    ),
                ),
            ],
        )
    }
}

impl WireSchema for ParticipantRecord<'_> {
    const NAME: &'static str = "ParticipantRecord";

    fn schema() -> Value {
        object_schema(
            &[
                "originId",
                "originUrl",
                "originContentDigest",
                "originFetchedAt",
                "sourceKind",
                "serviceCount",
                "datasetCount",
            ],
            &[
                ("originId", identifier_schema()),
                ("originUrl", public_url_schema()),
                ("originContentDigest", digest_schema()),
                ("originFetchedAt", timestamp_schema()),
                (
                    "sourceKind",
                    json!({"type": "string", "enum": ["dcat", "dsp"]}),
                ),
                ("publisher", text_schema()),
                ("publisherId", uri_identifier_schema()),
                ("publisherLanguage", language_tag_schema()),
                ("participantId", identifier_schema()),
                (
                    "serviceCount",
                    json!({"type": "integer", "minimum": 0, "maximum": MAXIMUM_SERVICES}),
                ),
                (
                    "datasetCount",
                    json!({"type": "integer", "minimum": 0, "maximum": MAXIMUM_SERVICES}),
                ),
            ],
        )
    }
}

impl WireSchema for ParticipantsResponse<'_> {
    const NAME: &'static str = "ParticipantsResponse";

    fn schema() -> Value {
        directory_response_schema(
            SchemaRef::<ParticipantRecord>::value(),
            MAXIMUM_ORIGINS.min(MAXIMUM_RESULT_RECORDS),
        )
    }
}

impl WireSchema for PublicOperation {
    const NAME: &'static str = "PublicOperation";

    fn schema() -> Value {
        object_schema(
            &["method", "path"],
            &[
                (
                    "operationId",
                    json!({
                        "type": "string", "minLength": 1, "maxLength": 128,
                        "pattern": "^[A-Za-z0-9._-]+$"
                    }),
                ),
                (
                    "method",
                    json!({
                        "type": "string",
                        "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"]
                    }),
                ),
                (
                    "path",
                    json!({
                        "type": "string", "minLength": 1, "maxLength": 2048,
                        "description": "Relative to the service endpoint. Each segment contains ASCII unreserved characters or a whole {name} template. Template names must be unique. Treat the path as metadata only.",
                        "pattern": r"^(?:/|(?:/(?!\.{1,2}(?:/|$))(?:[A-Za-z0-9._~-]+|\{(?!\.{1,2}\})[A-Za-z0-9._~-]{1,128}\}))+)$"
                    }),
                ),
                (
                    "summary",
                    json!({
                        "type": "string", "minLength": 1, "maxLength": 512,
                        "pattern": r"^(?=.*\S)[^\u0000-\u001f\u007f-\u009f\u2028\u2029]+$"
                    }),
                ),
            ],
        )
    }
}

impl WireSchema for OperationsResponse<'_> {
    const NAME: &'static str = "OperationsResponse";

    fn schema() -> Value {
        let mut schema = object_schema(
            &[
                "catalogRevision",
                "builtAt",
                "recordId",
                "serviceId",
                "originContentDigest",
                "items",
            ],
            &[
                ("catalogRevision", digest_schema()),
                ("builtAt", timestamp_schema()),
                ("recordId", identifier_schema()),
                ("serviceId", uri_identifier_schema()),
                ("originContentDigest", digest_schema()),
                ("contractUrl", public_url_schema()),
                ("openapiDigest", digest_schema()),
                (
                    "items",
                    bounded_array_schema(
                        SchemaRef::<PublicOperation>::value(),
                        0,
                        MAXIMUM_OPERATIONS_PER_SERVICE,
                        true,
                    ),
                ),
            ],
        );
        schema["if"] = json!({"required": ["openapiDigest"]});
        schema["then"] = json!({
            "required": ["contractUrl"],
            "properties": {"items": {"minItems": 1}}
        });
        schema["else"] = json!({
            "not": {"required": ["contractUrl"]},
            "properties": {"items": {"maxItems": 0}}
        });
        schema
    }
}

impl WireSchema for CatalogResponse<'_> {
    const NAME: &'static str = "CatalogResponse";

    fn schema() -> Value {
        directory_response_schema(
            json!({"oneOf": [
                SchemaRef::<ServiceRecord>::value(),
                SchemaRef::<DataServiceRecord>::value(),
            ]}),
            MAXIMUM_RESULT_RECORDS,
        )
    }
}

fn directory_response_schema(item: Value, maximum_items: usize) -> Value {
    object_schema(
        &["catalogRevision", "builtAt", "items"],
        &[
            ("catalogRevision", digest_schema()),
            ("builtAt", timestamp_schema()),
            ("items", bounded_array_schema(item, 0, maximum_items, false)),
        ],
    )
}

/// Generate the committed OpenAPI bytes. Object keys are serialized in stable
/// lexical order by `serde_json`, and the trailing newline is part of the
/// served contract.
pub fn generated_bytes() -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = serde_json::to_vec_pretty(&document())?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn document() -> Value {
    let mut paths = Map::new();
    let mut health = probe_operation("Check liveness", "Process is live");
    health["responses"]["200"]["content"] = json!({(JSON): {"schema": {
        "type": "object",
        "required": ["status"],
        "properties": {"status": {"const": "ok"}}
    }}});
    paths.insert(HEALTH_ROUTE.into(), json!({"get": health}));
    let mut openapi = probe_operation("Read the OpenAPI document", "Exact OpenAPI document");
    openapi["responses"]["200"]["content"] = json!({(OPENAPI_JSON): {"schema": {
        "type": "object",
        "required": ["openapi", "info", "paths"],
        "properties": {
            "openapi": {"const": "3.1.0"},
            "info": {"type": "object"},
            "paths": {"type": "object"}
        }
    }}});
    paths.insert(OPENAPI_ROUTE.into(), json!({"get": openapi}));
    let mut ready = probe_operation("Check readiness", "Immutable index is loaded");
    ready["responses"]["200"]["content"] = json!({(JSON): {"schema": {
        "type": "object",
        "required": ["status", "posture", "developmentSettings"],
        "properties": {
            "status": {"const": "ready"},
            "posture": {"enum": ["development", "production"]},
            "developmentSettings": {"type": "array", "items": {
                "type": "object", "required": ["code"],
                "properties": {"code": {"type": "string"}, "pointer": {"type": "string"}}
            }}
        }
    }}});
    paths.insert(READY_ROUTE.into(), json!({"get": ready}));
    paths.insert(
        EVIDENCE_TYPES_ROUTE.into(),
        json!({"post": {
            "summary": "Resolve evidence types for a requirement",
            "requestBody": {
                "required": true,
                "content": {
                    (JSON): {"schema": SchemaRef::<EvidenceTypeResolveRequest>::value()}
                }
            },
            "responses": dynamic_responses(
                "Complete exact mapping result",
                JSON,
                SchemaRef::<EvidenceTypeResolveResponse>::value(),
            )
        }}),
    );
    paths.insert(
        SERVICES_ROUTE.into(),
        search_path(
            "Search service descriptions",
            service_parameters(),
            JSON,
            SchemaRef::<ServiceSearchResponse>::value(),
        ),
    );
    paths.insert(
        CATALOG_ROUTE.into(),
        search_path(
            "Search public Evidence, DCAT 3 data service, and DSP 2025-1 connector descriptions (experimental)",
            catalog_parameters(),
            JSON,
            SchemaRef::<CatalogResponse>::value(),
        ),
    );
    paths.insert(
        DCAT_ROUTE.into(),
        search_path(
            "Export matching public catalogue records as a DCAT 3 JSON-LD 1.1 named-graph dataset (experimental)",
            catalog_parameters(),
            JSON_LD,
            json!({
                "type": "object",
                "required": ["@context", "@graph"],
                "properties": {
                    "@context": {"type": "object"},
                    "@graph": bounded_array_schema(
                        json!({"type": "object"}),
                        1,
                        MAXIMUM_RESULT_RECORDS + 1,
                        false
                    )
                }
            }),
        ),
    );

    paths.insert(
        PARTICIPANTS_ROUTE.into(),
        search_path(
            "List publisher and DSP participant claims by DCAT and DSP origin, including empty origins (experimental)",
            query_parameters(participant_filters()),
            JSON,
            SchemaRef::<ParticipantsResponse>::value(),
        ),
    );
    let mut operations = search_path(
        "List public operations from an operator-approved OpenAPI contract for one data service record (experimental)",
        json!([{
            "in": "query",
            "name": "recordId",
            "required": true,
            "description": "Supply exactly one recordId from the public catalogue.",
            "schema": identifier_schema()
        }]),
        JSON,
        SchemaRef::<OperationsResponse>::value(),
    );
    operations["get"]["responses"]["200"]["description"] = json!("Public metadata only. Services without an approved OpenAPI contract return an empty list and omit contractUrl and openapiDigest. Listing an operation grants no access.");
    operations["get"]["responses"]["404"] = response_ref("NotFound");
    paths.insert(OPERATIONS_ROUTE.into(), operations);

    let mut schemas = Map::new();
    insert_schema::<EvidenceTypeResolveRequest>(&mut schemas);
    insert_schema::<EvidenceTypeResolveResponse>(&mut schemas);
    insert_schema::<ResolvedAlternative>(&mut schemas);
    insert_schema::<ServiceRecord>(&mut schemas);
    insert_schema::<ServiceSearchResponse>(&mut schemas);
    insert_schema::<CatalogDatasetRef>(&mut schemas);
    insert_schema::<DataServiceRecord>(&mut schemas);
    insert_schema::<CatalogResponse>(&mut schemas);
    insert_schema::<ParticipantRecord>(&mut schemas);
    insert_schema::<ParticipantsResponse>(&mut schemas);
    insert_schema::<PublicOperation>(&mut schemas);
    insert_schema::<OperationsResponse>(&mut schemas);
    schemas.insert("Problem".into(), problem_schema());

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Registry Discovery",
            "version": env!("CARGO_PKG_VERSION")
        },
        "paths": paths,
        "security": [],
        "components": {
            "responses": problem_responses(),
            "schemas": schemas
        }
    })
}

fn insert_schema<T: WireSchema>(schemas: &mut Map<String, Value>) {
    schemas.insert(T::NAME.into(), T::schema());
}

fn probe_operation(summary: &str, description: &str) -> Value {
    json!({
        "summary": summary,
        "responses": {
            "200": {"description": description},
            "400": response_ref("InvalidRequest"),
            "503": response_ref("Unavailable")
        }
    })
}

fn search_path(summary: &str, parameters: Value, media: &str, schema: Value) -> Value {
    json!({"get": {
        "summary": summary,
        "description": format!(
            "Exact unranked search. The encoded query is limited to {MAXIMUM_QUERY_BYTES} bytes and all decoded values share one aggregate limit of {MAXIMUM_QUERY_VALUE_CHARACTERS} Unicode scalar values. Individual field maxima do not imply that their aggregate is accepted."
        ),
        "x-registry-maximum-query-bytes": MAXIMUM_QUERY_BYTES,
        "x-registry-maximum-decoded-query-value-characters": MAXIMUM_QUERY_VALUE_CHARACTERS,
        "parameters": parameters,
        "responses": dynamic_responses("Complete exact search result", media, schema)
    }})
}

fn dynamic_responses(description: &str, media: &str, schema: Value) -> Value {
    json!({
        "200": {
            "description": description,
            "content": {(media): {"schema": schema}}
        },
        "400": response_ref("InvalidRequest"),
        "422": response_ref("ResultBoundExceeded"),
        "503": response_ref("Unavailable")
    })
}

fn response_ref(name: &str) -> Value {
    json!({"$ref": format!("#/components/responses/{name}")})
}

fn problem_responses() -> Value {
    json!({
        "InvalidRequest": problem_response(
            "Invalid request or request body exceeds the configured bound",
        ),
        "NotFound": problem_response("No catalogue record has the requested recordId"),
        "ResultBoundExceeded": problem_response(
            "Complete result exceeds the configured bound",
        ),
        "Unavailable": problem_response(
            "Request exceeded the configured time limit or the response could not be produced",
        )
    })
}

fn problem_response(description: &str) -> Value {
    json!({
        "description": description,
        "headers": {
            "traceparent": {
                "description": "Canonical W3C Trace Context version 0; the trace identifier equals the problem traceId.",
                "required": true,
                "schema": {
                    "type": "string", "minLength": 55, "maxLength": 55,
                    "pattern": "^00-(?!0{32}-)[0-9a-f]{32}-(?!0{16}-)[0-9a-f]{16}-[0-9a-f]{2}$"
                }
            }
        },
        "content": {
            (PROBLEM_JSON): {
                "schema": {"$ref": "#/components/schemas/Problem"}
            }
        }
    })
}

fn participant_filters() -> [(&'static str, Value, usize); 2] {
    [
        ("originId", identifier_schema(), MAXIMUM_FILTER_VALUES),
        ("participantId", identifier_schema(), MAXIMUM_FILTER_VALUES),
    ]
}

fn catalog_parameters() -> Value {
    query_parameters(
        [
            ("recordId", identifier_schema(), MAXIMUM_FILTER_VALUES),
            ("serviceId", uri_identifier_schema(), MAXIMUM_FILTER_VALUES),
            (
                "serviceKind",
                json!({"type": "string", "enum": ["evidence", "data-service", "dsp-connector"]}),
                3,
            ),
            ("conformsTo", uri_identifier_schema(), MAXIMUM_FILTER_VALUES),
        ]
        .into_iter()
        .chain(participant_filters()),
    )
}

fn service_parameters() -> Value {
    query_parameters([
        ("recordId", identifier_schema(), MAXIMUM_FILTER_VALUES),
        ("serviceId", uri_identifier_schema(), MAXIMUM_FILTER_VALUES),
        (
            "serviceKind",
            json!({"type": "string", "enum": ["evidence"]}),
            1,
        ),
        (
            "jurisdiction",
            uri_identifier_schema(),
            MAXIMUM_FILTER_VALUES,
        ),
        ("conformsTo", uri_identifier_schema(), MAXIMUM_FILTER_VALUES),
        (
            "evidenceType",
            uri_identifier_schema(),
            MAXIMUM_FILTER_VALUES,
        ),
    ])
}

fn query_parameters(parameters: impl IntoIterator<Item = (&'static str, Value, usize)>) -> Value {
    let parameters = parameters
        .into_iter()
        .map(|(name, items, maximum_items)| {
            json!({
                "name": name,
                "in": "query",
                "description": format!(
                    "Repeated exact-match values sharing the operation-wide aggregate limit of {MAXIMUM_QUERY_VALUE_CHARACTERS} decoded Unicode scalar values."
                ),
                "style": "form",
                "explode": true,
                "schema": bounded_array_schema(
                    items,
                    1,
                    maximum_items,
                    name == "serviceKind",
                )
            })
        })
        .collect();
    Value::Array(parameters)
}

fn object_schema(required: &[&str], properties: &[(&str, Value)]) -> Value {
    let properties = properties
        .iter()
        .map(|(name, schema)| ((*name).to_owned(), schema.clone()))
        .collect::<Map<_, _>>();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties
    })
}

fn identifier_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": MAXIMUM_IDENTIFIER_CHARACTERS,
        "pattern": IDENTIFIER_PATTERN
    })
}

fn uri_identifier_schema() -> Value {
    json!({
        "type": "string",
        "format": "uri",
        "minLength": 1,
        "maxLength": MAXIMUM_IDENTIFIER_CHARACTERS,
        "pattern": URI_IDENTIFIER_PATTERN
    })
}

fn public_url_schema() -> Value {
    json!({
        "type": "string",
        "format": "uri",
        "minLength": 1,
        "maxLength": MAXIMUM_IDENTIFIER_CHARACTERS,
        "pattern": PUBLIC_URL_PATTERN
    })
}

fn text_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": MAXIMUM_TEXT_CHARACTERS,
        "pattern": TEXT_PATTERN
    })
}

fn language_tag_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": MAXIMUM_LANGUAGE_TAG_CHARACTERS,
        "pattern": LANGUAGE_TAG_PATTERN
    })
}

fn digest_schema() -> Value {
    json!({
        "type": "string",
        "minLength": DIGEST_LENGTH,
        "maxLength": DIGEST_LENGTH,
        "pattern": DIGEST_PATTERN
    })
}

fn timestamp_schema() -> Value {
    json!({
        "type": "string",
        "format": "date-time",
        "maxLength": 64
    })
}

fn service_identifier_list_schema(minimum_items: usize) -> Value {
    bounded_array_schema(
        uri_identifier_schema(),
        minimum_items,
        MAXIMUM_VALUES_PER_FIELD,
        true,
    )
}

fn bounded_array_schema(
    items: Value,
    minimum_items: usize,
    maximum_items: usize,
    unique_items: bool,
) -> Value {
    json!({
        "type": "array",
        "items": items,
        "minItems": minimum_items,
        "maxItems": maximum_items,
        "uniqueItems": unique_items
    })
}

fn problem_schema() -> Value {
    let variants = PROBLEM_CONTRACTS
        .into_iter()
        .map(|(type_uri, title, status, code, detail)| {
            object_schema(
                &["type", "title", "status", "detail", "code", "traceId"],
                &[
                    (
                        "type",
                        json!({"type": "string", "format": "uri", "const": type_uri}),
                    ),
                    ("title", json!({"type": "string", "const": title})),
                    ("status", json!({"type": "integer", "const": status})),
                    ("detail", json!({"type":"string", "maxLength":1024, "const":detail})),
                    ("code", json!({"type":"string", "maxLength":128, "pattern":"^[a-z][a-z0-9-]*[.][a-z][a-z0-9-]*$", "const":code})),
                    ("traceId", json!({"type":"string", "minLength":32, "maxLength":32, "pattern":"^[0-9a-f]{32}$", "not":{"const":"00000000000000000000000000000000"}})),
                ],
            )
        })
        .collect::<Vec<_>>();
    json!({"oneOf": variants})
}

#[cfg(test)]
mod tests {
    use registry_discovery_profile::ServiceKind;
    use serde::Serialize;

    use super::*;

    #[test]
    fn committed_openapi_is_the_deterministic_generator_output() {
        assert_eq!(generated_bytes().unwrap(), OPENAPI_BYTES);
    }

    #[test]
    fn openapi_identifies_the_discovery_package_version() {
        assert_eq!(document()["info"]["version"], env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn experimental_labels_apply_only_to_public_directory_operations() {
        let doc = document();
        for route in [
            CATALOG_ROUTE,
            DCAT_ROUTE,
            PARTICIPANTS_ROUTE,
            OPERATIONS_ROUTE,
            SERVICES_ROUTE,
        ] {
            let summary = doc["paths"][route]["get"]["summary"].as_str().unwrap();
            assert_eq!(
                summary.contains("(experimental)"),
                route != SERVICES_ROUTE,
                "{route}"
            );
        }
    }

    #[test]
    fn catalog_operations_advertise_the_same_filters_and_distinct_wire_formats() {
        let document = document();
        let catalog = &document["paths"]["/v1/catalog"]["get"];
        let dcat = &document["paths"]["/v1/catalog.jsonld"]["get"];
        assert_eq!(catalog["parameters"], dcat["parameters"]);
        let parameters = catalog["parameters"].as_array().unwrap();
        assert_eq!(
            parameters
                .iter()
                .map(|item| item["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "recordId",
                "serviceId",
                "serviceKind",
                "conformsTo",
                "originId",
                "participantId"
            ]
        );
        let kinds = &parameters[2]["schema"];
        assert_eq!(
            kinds["items"]["enum"],
            json!(["evidence", "data-service", "dsp-connector"])
        );
        assert_eq!(kinds["maxItems"], 3);
        assert_eq!(kinds["uniqueItems"], true);
        assert_eq!(
            catalog["responses"]["200"]["content"][JSON]["schema"]["$ref"],
            "#/components/schemas/CatalogResponse"
        );
        assert_eq!(
            dcat["responses"]["200"]["content"]["application/ld+json"]["schema"]["type"],
            "object"
        );
        let schemas = &document["components"]["schemas"];
        let items = &schemas["CatalogResponse"]["properties"]["items"];
        assert_eq!(items["maxItems"], MAXIMUM_RESULT_RECORDS);
        assert_eq!(
            items["items"]["oneOf"],
            json!([
                {"$ref": "#/components/schemas/ServiceRecord"},
                {"$ref": "#/components/schemas/DataServiceRecord"}
            ])
        );
    }

    #[test]
    fn public_directory_documents_repeated_filters_and_a_single_required_record() {
        let document = document();
        let paths = &document["paths"];
        let participants = &paths["/v1/participants"]["get"];
        let operations = &paths["/v1/operations"]["get"];
        assert_eq!(
            participants["parameters"].as_array().unwrap(),
            &paths["/v1/catalog"]["get"]["parameters"]
                .as_array()
                .unwrap()[4..]
        );
        let query = operations["parameters"].as_array().unwrap();
        assert_eq!(query.len(), 1);
        assert_eq!(query[0]["name"], "recordId");
        assert_eq!(query[0]["required"], true);
        assert_eq!(query[0]["schema"], identifier_schema());
        assert_eq!(operations["responses"]["404"], response_ref("NotFound"));
        for operation in [participants, operations] {
            assert_eq!(
                operation["x-registry-maximum-query-bytes"],
                MAXIMUM_QUERY_BYTES
            );
            assert_eq!(
                operation["responses"]["422"],
                response_ref("ResultBoundExceeded")
            );
        }
        let schemas = &document["components"]["schemas"];
        for name in [
            "ParticipantsResponse",
            "OperationsResponse",
            "CatalogResponse",
        ] {
            assert!(schemas[name]["required"]
                .as_array()
                .unwrap()
                .contains(&json!("builtAt")));
            assert_eq!(schemas[name]["properties"]["builtAt"], timestamp_schema());
        }
        assert_eq!(
            schemas["ParticipantRecord"]["properties"]["originFetchedAt"],
            timestamp_schema()
        );
        assert!(schemas["ServiceSearchResponse"]["properties"]
            .get("builtAt")
            .is_none());
        assert_eq!(
            schemas["OperationsResponse"]["properties"]["items"]["maxItems"],
            256
        );
        assert_eq!(
            schemas["OperationsResponse"]["properties"]["openapiDigest"],
            digest_schema()
        );
        let properties = &schemas["PublicOperation"]["properties"];
        assert_eq!(properties["operationId"]["maxLength"], 128);
        assert_eq!(properties["path"]["maxLength"], 2048);
        assert_eq!(properties["summary"]["maxLength"], 512);
        assert_eq!(
            properties["method"]["enum"],
            json!(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"])
        );
    }

    #[cfg(feature = "server")]
    #[test]
    fn problem_schema_pins_the_runtime_inventory_and_trace_header() {
        let generated = document();
        let variants = generated["components"]["schemas"]["Problem"]["oneOf"]
            .as_array()
            .unwrap();
        for problem in crate::problem::ProblemCode::ALL {
            let variant = variants
                .iter()
                .find(|variant| variant["properties"]["type"]["const"] == problem.type_uri())
                .unwrap();
            assert_eq!(variant["properties"]["title"]["const"], problem.title());
            assert_eq!(
                variant["properties"]["status"]["const"],
                problem.status().as_u16()
            );
            assert_eq!(variant["properties"]["code"]["const"], problem.code());
            assert_eq!(
                variant["properties"]["detail"]["const"],
                problem.description()
            );
        }
        for response in generated["components"]["responses"]
            .as_object()
            .unwrap()
            .values()
        {
            let header = &response["headers"]["traceparent"];
            assert_eq!(header["required"], true);
            assert_eq!(header["schema"]["maxLength"], 55);
        }
    }

    #[test]
    fn component_property_names_match_the_serialized_wire_models() {
        assert_wire_properties(&EvidenceTypeResolveRequest {
            requirement_id: "urn:example:requirement".into(),
            jurisdiction: Some("urn:example:jurisdiction".into()),
        });
        assert_wire_properties(&ResolvedAlternative {
            evidence_type_list_id: "urn:example:list".into(),
            evidence_type_ids: vec!["urn:example:type".into()],
            mapping_id: "mapping".into(),
            mapping_authority_id: "urn:example:authority".into(),
        });
        assert_wire_properties(&EvidenceTypeResolveResponse {
            requirement_id: "urn:example:requirement".into(),
            jurisdiction: Some("urn:example:jurisdiction".into()),
            mapping_revision: "sha256:revision".into(),
            alternatives: Vec::new(),
        });
        assert_wire_properties(&ServiceRecord {
            record_id: "record".into(),
            binding_id: "binding".into(),
            service_id: "urn:example:service".into(),
            service_kind: ServiceKind::Evidence,
            title: "Service".into(),
            description: "Description".into(),
            endpoint_url: "https://service.example.invalid".into(),
            publisher_id: Some("urn:example:publisher".into()),
            operator_id: Some("urn:example:operator".into()),
            registry_authority_id: Some("urn:example:registry".into()),
            legal_issuer_id: Some("urn:example:issuer".into()),
            technical_provider_id: Some("urn:example:provider".into()),
            jurisdictions: vec!["urn:example:jurisdiction".into()],
            conforms_to: vec!["urn:example:profile".into()],
            evidence_type_ids: vec!["urn:example:type".into()],
            semantic_class_ids: Vec::new(),
            operation_family_ids: Vec::new(),
            origin_id: "origin".into(),
            origin_url: "https://origin.example.invalid/catalog.jsonld".into(),
            origin_content_digest: "sha256:digest".into(),
            origin_fetched_at: "2026-08-14T00:00:00Z".into(),
        });
        assert_wire_properties(&ServiceSearchResponse {
            catalog_revision: "sha256:revision".into(),
            items: Vec::new(),
        });
        let dataset_ref = CatalogDatasetRef {
            id: "https://example.org/datasets/1".into(),
            title: Some("Dataset".into()),
            title_language: Some("en".into()),
        };
        assert_wire_properties(&dataset_ref);
        assert_wire_properties(&DataServiceRecord {
            record_id: "record".into(),
            service_id: "urn:example:service".into(),
            service_kind: crate::model::DataServiceKind::DataService,
            title: "Data service".into(),
            title_language: Some("en".into()),
            description: Some("Public data service".into()),
            description_language: Some("en".into()),
            publisher: Some("Publisher".into()),
            publisher_id: Some("https://example.org/publisher".into()),
            publisher_language: Some("en".into()),
            participant_id: Some("participant".into()),
            endpoint_url: Some("https://service.example.invalid".into()),
            endpoint_description: Some("https://service.example.invalid/openapi.json".into()),
            conforms_to: Vec::new(),
            serves_datasets: vec![dataset_ref],
            origin_id: "origin".into(),
            origin_url: "https://origin.example.invalid/catalog.jsonld".into(),
            origin_content_digest: "sha256:digest".into(),
            origin_fetched_at: "2026-08-14T00:00:00Z".into(),
        });
        assert_wire_properties(&CatalogResponse {
            catalog_revision: "sha256:revision",
            built_at: "2026-08-14T00:00:00Z",
            items: Vec::new(),
            dsp_datasets: Vec::new(),
            index: None,
        });
        assert_wire_properties(&ParticipantRecord {
            origin_id: "origin",
            origin_url: "https://origin.example.invalid/catalog.jsonld",
            origin_content_digest: "sha256:digest",
            origin_fetched_at: "2026-08-14T00:00:00Z",
            source_kind: crate::model::OriginKind::Dsp,
            publisher: Some("Publisher"),
            publisher_id: Some("https://example.org/publisher"),
            publisher_language: Some("en"),
            participant_id: Some("participant"),
            service_count: 0,
            dataset_count: 0,
        });
        assert_wire_properties(&ParticipantsResponse {
            catalog_revision: "sha256:revision",
            built_at: "2026-08-14T00:00:00Z",
            items: Vec::new(),
        });
        let operation = PublicOperation {
            operation_id: Some("lookup".into()),
            method: "GET".into(),
            path: "/items/{id}".into(),
            summary: Some("Look up an item".into()),
        };
        assert_wire_properties(&operation);
        assert_wire_properties(&OperationsResponse {
            catalog_revision: "sha256:revision",
            built_at: "2026-08-14T00:00:00Z",
            record_id: "record",
            service_id: "urn:example:service",
            origin_content_digest: "sha256:digest",
            contract_url: Some("https://service.example.invalid/openapi.json"),
            openapi_digest: Some("sha256:openapi"),
            items: &[operation],
        });
    }

    #[test]
    fn openapi_publishes_the_compiled_query_and_wire_bounds() {
        let document = document();
        let operation = &document["paths"][SERVICES_ROUTE]["get"];
        assert_eq!(
            operation["x-registry-maximum-query-bytes"],
            MAXIMUM_QUERY_BYTES
        );
        assert_eq!(
            operation["x-registry-maximum-decoded-query-value-characters"],
            MAXIMUM_QUERY_VALUE_CHARACTERS
        );
        assert!(operation["description"]
            .as_str()
            .is_some_and(|description| description.contains("Individual field maxima")));
        let parameters = operation["parameters"].as_array().unwrap();
        for parameter in parameters {
            let name = parameter["name"].as_str().unwrap();
            let expected = if name == "serviceKind" {
                1
            } else {
                MAXIMUM_FILTER_VALUES
            };
            assert_eq!(parameter["schema"]["minItems"], 1);
            assert_eq!(parameter["schema"]["maxItems"], expected);
            assert_eq!(parameter["schema"]["uniqueItems"], name == "serviceKind");
            assert!(parameter["description"].as_str().is_some_and(
                |description| description.contains(&MAXIMUM_QUERY_VALUE_CHARACTERS.to_string())
            ));
        }
        let parameter = |name: &str| {
            parameters
                .iter()
                .find(|parameter| parameter["name"] == name)
                .unwrap()
        };
        assert_eq!(
            parameter("recordId")["schema"]["items"]["maxLength"],
            MAXIMUM_IDENTIFIER_CHARACTERS
        );
        assert_eq!(
            parameter("recordId")["schema"]["items"]["pattern"],
            IDENTIFIER_PATTERN
        );
        assert_eq!(parameter("serviceId")["schema"]["items"]["format"], "uri");
        assert_eq!(
            parameter("serviceId")["schema"]["items"]["pattern"],
            URI_IDENTIFIER_PATTERN
        );

        let schemas = &document["components"]["schemas"];
        assert_eq!(
            schemas[ServiceSearchResponse::NAME]["properties"]["items"]["maxItems"],
            MAXIMUM_RESULT_RECORDS
        );
        assert_eq!(
            schemas[EvidenceTypeResolveResponse::NAME]["properties"]["alternatives"]["maxItems"],
            MAXIMUM_RESULT_ALTERNATIVES
        );
        assert_eq!(
            schemas[ResolvedAlternative::NAME]["properties"]["evidenceTypeIds"]["maxItems"],
            MAXIMUM_EVIDENCE_TYPES_PER_ALTERNATIVE
        );
        assert_eq!(
            schemas[ServiceRecord::NAME]["properties"]["jurisdictions"]["maxItems"],
            MAXIMUM_VALUES_PER_FIELD
        );
        assert_eq!(
            schemas[ServiceRecord::NAME]["properties"]["title"]["maxLength"],
            MAXIMUM_TEXT_CHARACTERS
        );
        assert_eq!(
            schemas[ServiceRecord::NAME]["properties"]["endpointUrl"]["format"],
            "uri"
        );
        assert_eq!(
            schemas[ServiceRecord::NAME]["properties"]["endpointUrl"]["pattern"],
            PUBLIC_URL_PATTERN
        );
        assert!(PUBLIC_URL_PATTERN.contains("(?!.*//)"));
        assert_eq!(
            schemas[ServiceRecord::NAME]["properties"]["originContentDigest"]["maxLength"],
            DIGEST_LENGTH
        );
        assert_eq!(
            schemas[ServiceRecord::NAME]["properties"]["originContentDigest"]["pattern"],
            DIGEST_PATTERN
        );
        assert_eq!(
            schemas[EvidenceTypeResolveRequest::NAME]["properties"]["requirementId"]["maxLength"],
            MAXIMUM_IDENTIFIER_CHARACTERS
        );
        let problems = schemas["Problem"]["oneOf"].as_array().unwrap();
        assert_eq!(problems.len(), PROBLEM_CONTRACTS.len());
        for (schema, (type_uri, title, status, code, detail)) in
            problems.iter().zip(PROBLEM_CONTRACTS)
        {
            assert_eq!(schema["properties"]["type"]["const"], type_uri);
            assert_eq!(schema["properties"]["title"]["const"], title);
            assert_eq!(schema["properties"]["status"]["const"], status);
            assert_eq!(schema["properties"]["code"]["const"], code);
            assert_eq!(schema["properties"]["detail"]["const"], detail);
        }
    }

    fn assert_wire_properties<T: Serialize + WireSchema>(value: &T) {
        let serialized = serde_json::to_value(value).unwrap();
        let serialized = serialized.as_object().unwrap().keys().collect::<Vec<_>>();
        let schema = T::schema();
        let properties = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>();
        assert_eq!(serialized, properties, "{}", T::NAME);
    }
}
