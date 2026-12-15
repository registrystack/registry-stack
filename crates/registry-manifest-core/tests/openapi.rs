// SPDX-License-Identifier: Apache-2.0

use registry_manifest_core::openapi::{
    extract_public_openapi, select_public_openapi, ExtractedOperation, OpenApiError,
    MAX_OPENAPI_BYTES,
};
use registry_manifest_core::sha256_uri;
use serde_json::{json, Value};

const CONTRACT_URL: &str = "https://adapter.example.org/status.openapi.json";

#[test]
fn extracts_operations_including_absent_operation_id_and_resolves_servers() {
    let source = br#"{
        "openapi": "3.1.0",
        "info": { "title": "Status API", "version": "1.0.0" },
        "servers": [{ "url": "/govstack/registries" }],
        "paths": {
            "/v1/collections/individuals/lookup": {
                "post": {
                    "operationId": "lookupIndividuals",
                    "summary": "Check individual status"
                }
            },
            "/health": {
                "get": {
                    "summary": "Liveness check"
                }
            }
        }
    }"#;

    let extracted = extract_public_openapi(
        source,
        CONTRACT_URL,
        Some("https://adapter.example.org/govstack/registries"),
    )
    .expect("valid OpenAPI extracts");

    assert_eq!(extracted.openapi_digest, sha256_uri(source));
    assert_eq!(
        extracted.resolved_server_url,
        "https://adapter.example.org/govstack/registries"
    );
    assert_eq!(
        extracted.operations,
        vec![
            ExtractedOperation {
                operation_id: None,
                method: "GET".to_owned(),
                path: "/health".to_owned(),
                summary: Some("Liveness check".to_owned()),
            },
            ExtractedOperation {
                operation_id: Some("lookupIndividuals".to_owned()),
                method: "POST".to_owned(),
                path: "/v1/collections/individuals/lookup".to_owned(),
                summary: Some("Check individual status".to_owned()),
            },
        ]
    );

    // Trailing slash differences match cleanly; mismatched host/path is rejected.
    assert!(extract_public_openapi(
        source,
        CONTRACT_URL,
        Some("https://adapter.example.org/govstack/registries/")
    )
    .is_ok());
    assert_eq!(
        extract_public_openapi(
            source,
            CONTRACT_URL,
            Some("https://other.example.org/govstack/registries")
        ),
        Err(OpenApiError::ServerMismatch)
    );
}

#[test]
fn defaults_omitted_servers_to_contract_origin_and_validates_absolute_servers() {
    let omitted = br#"{
        "openapi": "3.0.3",
        "paths": {
            "/v1/check": { "head": {} }
        }
    }"#;
    let extracted = extract_public_openapi(
        omitted,
        "https://adapter.example.org/docs/openapi.json",
        Some("https://adapter.example.org"),
    )
    .expect("omitted servers defaults to /");
    assert_eq!(
        extracted.resolved_server_url,
        "https://adapter.example.org/"
    );

    let absolute = br#"{
        "openapi": "3.1.0",
        "servers": [{ "url": "https://api.example.org/v2" }],
        "paths": {
            "/status": { "get": { "operationId": "status" } }
        }
    }"#;
    let extracted_abs = extract_public_openapi(
        absolute,
        "https://docs.example.org/openapi.json",
        Some("https://api.example.org/v2"),
    )
    .expect("absolute server resolves");
    assert_eq!(
        extracted_abs.resolved_server_url,
        "https://api.example.org/v2"
    );

    let loopback = br#"{
        "openapi": "3.1.0",
        "servers": [{ "url": "/api" }],
        "paths": {
            "/status": { "get": { "operationId": "status" } }
        }
    }"#;
    assert_eq!(
        extract_public_openapi(
            loopback,
            "http://127.0.0.1:8080/openapi.json",
            Some("http://127.0.0.1:8080/api")
        )
        .expect("loopback http allowed")
        .resolved_server_url,
        "http://127.0.0.1:8080/api"
    );

    let cleartext = br#"{
        "openapi": "3.1.0",
        "servers": [{ "url": "http://api.example.org/v2" }],
        "paths": { "/status": { "get": {} } }
    }"#;
    assert_eq!(
        extract_public_openapi(cleartext, CONTRACT_URL, None),
        Err(OpenApiError::InvalidServer)
    );

    let multiple_conflicting = br#"{
        "openapi": "3.1.0",
        "servers": [
            { "url": "https://a.example.org/v1" },
            { "url": "https://b.example.org/v1" }
        ],
        "paths": { "/status": { "get": {} } }
    }"#;
    assert_eq!(
        extract_public_openapi(multiple_conflicting, CONTRACT_URL, None),
        Err(OpenApiError::InvalidServer)
    );

    let with_variables = br#"{
        "openapi": "3.1.0",
        "servers": [{
            "url": "https://{env}.example.org/v1",
            "variables": { "env": { "default": "prod" } }
        }],
        "paths": { "/status": { "get": {} } }
    }"#;
    assert_eq!(
        extract_public_openapi(with_variables, CONTRACT_URL, None),
        Err(OpenApiError::InvalidServer)
    );

    let operation_override = br#"{
        "openapi": "3.1.0",
        "servers": [{ "url": "https://adapter.example.org/v1" }],
        "paths": {
            "/status": {
                "get": {
                    "servers": [{ "url": "https://other.example.org/v1" }]
                }
            }
        }
    }"#;
    assert_eq!(
        extract_public_openapi(operation_override, CONTRACT_URL, None),
        Err(OpenApiError::InvalidServer)
    );
}

#[test]
fn rejects_external_unresolved_cyclic_and_path_item_refs() {
    let external = br#"{
        "openapi": "3.1.0",
        "paths": {
            "/records": {
                "get": {
                    "parameters": [{ "$ref": "./other.json#/components/parameters/id" }]
                }
            }
        }
    }"#;
    assert_eq!(
        extract_public_openapi(external, CONTRACT_URL, None),
        Err(OpenApiError::ExternalReference)
    );

    let unresolved = br##"{
        "openapi": "3.1.0",
        "paths": {
            "/records": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/Missing" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }"##;
    assert_eq!(
        extract_public_openapi(unresolved, CONTRACT_URL, None),
        Err(OpenApiError::UnresolvedReference)
    );

    let cyclic = br##"{
        "openapi": "3.1.0",
        "components": {
            "schemas": {
                "A": { "$ref": "#/components/schemas/B" },
                "B": { "$ref": "#/components/schemas/A" }
            }
        },
        "paths": {
            "/records": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/A" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }"##;
    assert_eq!(
        extract_public_openapi(cyclic, CONTRACT_URL, None),
        Err(OpenApiError::UnresolvedReference)
    );

    let path_item_ref = br##"{
        "openapi": "3.1.0",
        "components": {
            "pathItems": {
                "other": { "get": { "operationId": "other" } }
            }
        },
        "paths": {
            "/other": { "$ref": "#/components/pathItems/other" }
        }
    }"##;
    assert_eq!(
        extract_public_openapi(path_item_ref, CONTRACT_URL, None),
        Err(OpenApiError::UnresolvedReference)
    );
}

#[test]
fn selects_openspp_lookup_with_transitive_components_and_strips_examples() {
    let raw = include_bytes!(
        "../../../products/adapter/examples/openspp-consultation/generated/openapi.json"
    );
    let mut with_examples: Value = serde_json::from_slice(raw).expect("openspp openapi parses");
    with_examples["components"]["schemas"]["external-id"]["example"] =
        json!({ "recordId": "PRIVATE-001" });
    with_examples["paths"]["/v1/collections/individuals/lookup"]["post"]["requestBody"]
        ["content"]["application/json"]["examples"] = json!({
        "private": { "value": { "selector": "by-external-id", "values": { "recordId": "SECRET" } } }
    });
    let bytes = serde_json::to_vec(&with_examples).expect("serialize");

    let projected = select_public_openapi(&bytes, &["lookupIndividuals"], None)
        .expect("select lookupIndividuals");

    assert_eq!(projected["openapi"], "3.1.0");
    assert_eq!(
        projected["servers"],
        json!([{ "url": "/govstack/registries" }])
    );
    let paths = projected["paths"].as_object().expect("paths");
    assert_eq!(paths.len(), 1);
    assert!(paths.contains_key("/v1/collections/individuals/lookup"));
    assert!(!paths.contains_key("/v1/capabilities"));
    assert!(!paths.contains_key("/v1/collections/individuals/records/{recordId}"));

    let schemas = projected["components"]["schemas"]
        .as_object()
        .expect("schemas");
    for required in [
        "Problem",
        "ValidationProblem",
        "external-id",
        "individual-status",
    ] {
        assert!(schemas.contains_key(required), "missing schema {required}");
    }
    assert!(
        !schemas.contains_key("UnprocessableContentProblem"),
        "unused schema must be omitted"
    );
    assert!(projected["components"]["securitySchemes"]
        .as_object()
        .expect("securitySchemes")
        .contains_key("bearerAuth"));

    let serialized = serde_json::to_string(&projected).expect("serialize projected");
    assert!(!serialized.contains("PRIVATE-001"));
    assert!(!serialized.contains("SECRET"));
    assert!(!serialized.contains("retrieveIndividuals"));
    assert!(!serialized.contains("getCallerCapabilities"));
    assert!(!serialized.contains("UnprocessableContentProblem"));

    // Verify exact byte-for-byte match against the checked-in OpenSPP status.openapi.json fixture.
    let projected_clean =
        select_public_openapi(raw, &["lookupIndividuals"], None).expect("clean projection");
    let checked_in: Value = serde_json::from_slice(include_bytes!(
        "../../../products/adapter/examples/openspp-consultation/generated/status.openapi.json"
    ))
    .expect("checked-in status.openapi.json parses");
    assert_eq!(projected_clean, checked_in);
}

#[test]
fn extraction_requires_named_security_schemes_but_allows_anonymous_operations() {
    let mut source = json!({
        "openapi": "3.1.0",
        "info": {"title": "Status", "version": "1"},
        "security": [{"bearerAuth": []}],
        "paths": {"/status": {"get": {"operationId": "status"}}}
    });
    let extract = |document: &Value| {
        extract_public_openapi(&serde_json::to_vec(document).unwrap(), CONTRACT_URL, None)
    };
    assert_eq!(extract(&source), Err(OpenApiError::UnresolvedReference));

    source["components"] = json!({"securitySchemes": {
        "bearerAuth": {"type": "http", "scheme": "bearer"}
    }});
    extract(&source).expect("inherited scheme resolves");
    source["paths"]["/status"]["get"]["security"] = json!([{"other": []}]);
    assert_eq!(extract(&source), Err(OpenApiError::UnresolvedReference));
    source["paths"]["/status"]["get"]["security"] = json!([{}]);
    extract(&source).expect("an anonymous alternative needs no named scheme");
    source["paths"]["/status"]["get"]["security"] = json!([]);
    extract(&source).expect("operation can remove inherited security");
}

#[test]
fn projection_respects_selected_path_servers_unless_explicitly_overridden() {
    let mut source = json!({
        "openapi": "3.1.0",
        "info": {"title": "Status", "version": "1"},
        "servers": [{"url": "/v1"}],
        "paths": {
            "/status": {
                "servers": [{"url": "/v2"}],
                "get": {"operationId": "status"}
            },
            "/other": {"servers": [{"url": "/v3"}], "get": {"operationId": "other"}}
        }
    });
    let bytes = serde_json::to_vec(&source).unwrap();
    assert_eq!(
        select_public_openapi(&bytes, &["status"], None),
        Err(OpenApiError::InvalidServer)
    );
    let endpoint = "https://api.example.org/public";
    let overridden = select_public_openapi(&bytes, &["status"], Some(endpoint)).unwrap();
    assert_eq!(overridden["servers"], json!([{"url": endpoint}]));
    assert!(overridden["paths"]["/status"].get("servers").is_none());

    source["paths"]["/status"]["servers"] = json!([{"url": "/v1", "description": "Status"}]);
    let bytes = serde_json::to_vec(&source).unwrap();
    let selected = select_public_openapi(&bytes, &["status"], None).unwrap();
    assert_eq!(
        selected["paths"]["/status"]["servers"],
        source["paths"]["/status"]["servers"]
    );
}

#[test]
fn projection_preserves_schema_literals_and_removes_only_annotations() {
    let literal = json!({"example":"x","nested":[{"examples":[true]}]});
    let dependencies = json!({"example":["enum"],"examples":["default"]});
    let source = json!({
        "openapi":"3.1.0", "info":{"title":"Status","version":"1"},
        "components":{"schemas":{"Status":{
            "type":"object","dependentRequired":dependencies,"properties":{
                "example":{"const":literal,"examples":[1]},
                "enum":{"enum":[literal],"example":1},
                "default":{"default":literal,"examples":[2]}
            }
        }}},
        "paths":{"/status":{"get":{
            "operationId":"status",
            "responses":{"default":{"description":"Fallback","content":{
                "application/json":{"example":"remove","schema":{"allOf":[
                    {"$ref":"#/components/schemas/Status"},
                    {"const":literal,"example":"remove"}
                ]}}
            }}}
        }}}
    });
    let projected =
        select_public_openapi(&serde_json::to_vec(&source).unwrap(), &["status"], None).unwrap();
    let status = &projected["components"]["schemas"]["Status"];
    assert_eq!(status["dependentRequired"], dependencies);
    let properties = &status["properties"];
    assert_eq!(
        properties,
        &json!({"example":{"const":literal},"enum":{"enum":[literal]},"default":{"default":literal}})
    );
    let media = &projected["paths"]["/status"]["get"]["responses"]["default"]["content"]
        ["application/json"];
    assert!(media.get("example").is_none());
    assert_eq!(media["schema"]["allOf"][1], json!({"const":literal}));
}

#[test]
fn literal_ref_fields_do_not_add_unrelated_components_to_the_public_contract() {
    let literal = json!({"$ref":"#/components/schemas/Private","examples":["retained"]});
    let source = json!({
        "openapi":"3.1.0","info":{"title":"Status","version":"1"},
        "components":{"schemas":{"Private":{"type":"string","description":"unrelated"}}},
        "paths":{"/status":{"get":{
            "operationId":"status", "parameters":[{"name":"kind","in":"query","schema":{
                "enum":[literal,{"$ref":"literal value"}], "dependentRequired":{"$ref":["example"]}
            }}]
        }}}
    });
    let projected =
        select_public_openapi(&serde_json::to_vec(&source).unwrap(), &["status"], None).unwrap();
    assert!(projected.get("components").is_none());
    assert_eq!(projected["paths"], source["paths"]);
}

#[test]
fn selected_callbacks_keep_inline_referenced_and_inherited_security() {
    let mut source = json!({
        "openapi":"3.1.0","info":{"title":"Notify","version":"1"},
        "security":[{"root":[]}],
        "paths":{"/subscribe":{"post":{
            "operationId":"subscribe","security":[],
            "callbacks":{
                "ready":{"{$request.body#/ready}":{"post":{"security":[{"inline":[]}]}}},
                "updated":{"$ref":"#/components/callbacks/updated"}
            }
        }}},
        "components":{
            "callbacks":{
                "updated":{"{$request.body#/onUpdate}":{"$ref":"#/components/pathItems/update"}},
                "unused":{"{$request.body#/unused}":{"post":{"security":[{"private":[]}]}}}
            },
            "pathItems":{"update":{
                "put":{"security":[{"notify":["write"]}],"callbacks":{"again":{"$ref":"#/components/callbacks/updated"}}},
                "post":{"responses":{"200":{"description":"ok"}}}
            }},
            "securitySchemes":{
                "root":{"type":"http","scheme":"bearer"},
                "inline":{"type":"http","scheme":"basic"},
                "notify":{"type":"openIdConnect","openIdConnectUrl":"https://example.org/auth"},
                "private":{"type":"http","scheme":"bearer"}
            }
        }
    });
    let select = |document: &Value| {
        select_public_openapi(&serde_json::to_vec(document).unwrap(), &["subscribe"], None)
    };
    let projected = select(&source).unwrap();
    assert_eq!(projected["security"], source["security"]);
    let schemes = &projected["components"]["securitySchemes"];
    for name in ["root", "inline", "notify"] {
        assert_eq!(schemes[name], source["components"]["securitySchemes"][name]);
    }
    assert!(schemes.get("private").is_none());
    assert!(projected["components"]["callbacks"].get("unused").is_none());
    source["components"]["securitySchemes"]
        .as_object_mut()
        .unwrap()
        .remove("notify");
    assert_eq!(select(&source), Err(OpenApiError::UnresolvedReference));
    assert_eq!(
        extract_public_openapi(&serde_json::to_vec(&source).unwrap(), CONTRACT_URL, None),
        Err(OpenApiError::UnresolvedReference)
    );
}

#[test]
fn projection_keeps_scheme_and_scope_names_that_resemble_example_fields() {
    let source = json!({
        "openapi": "3.1.0",
        "info": {"title": "Status", "version": "1"},
        "components": {"securitySchemes": {
            "example": {"type": "http", "scheme": "bearer"},
            "examples": {"type": "oauth2", "flows": {"clientCredentials": {
                "tokenUrl": "https://auth.example.org/token",
                "scopes": {"example": "Read status"}
            }}}
        }},
        "paths": {"/status": {"get": {
            "operationId": "status",
            "security": [{"example": []}, {"examples": ["example"]}]
        }}}
    });
    let bytes = serde_json::to_vec(&source).unwrap();
    let selected = select_public_openapi(&bytes, &["status"], None).unwrap();
    assert_eq!(
        selected["paths"]["/status"]["get"]["security"],
        source["paths"]["/status"]["get"]["security"]
    );
    assert_eq!(selected["components"], source["components"]);
}

#[test]
fn select_public_openapi_supports_server_override_and_bounds() {
    let source = br#"{
        "openapi": "3.1.0",
        "info": { "title": "Demo", "version": "1.0.0" },
        "security": [{ "topAuth": [] }],
        "components": {
            "securitySchemes": {
                "topAuth": { "type": "http", "scheme": "bearer" },
                "unusedAuth": { "type": "apiKey", "in": "header", "name": "X-Unused" }
            }
        },
        "paths": {
            "/a": {
                "parameters": [{ "name": "traceparent", "in": "header", "schema": { "type": "string" } }],
                "get": { "operationId": "readA", "summary": "Read A" }
            },
            "/b": {
                "post": { "operationId": "writeB" }
            }
        }
    }"#;
    let projected =
        select_public_openapi(source, &["readA"], Some("https://public.example.org/api"))
            .expect("select with override");
    assert_eq!(
        projected["servers"],
        json!([{ "url": "https://public.example.org/api" }])
    );
    assert_eq!(projected["security"], json!([{ "topAuth": [] }]));
    let schemes = projected["components"]["securitySchemes"]
        .as_object()
        .expect("schemes");
    assert!(schemes.contains_key("topAuth"));
    assert!(!schemes.contains_key("unusedAuth"));
    assert!(projected["paths"]["/a"]["parameters"].is_array());

    assert_eq!(
        select_public_openapi(source, &[], None),
        Err(OpenApiError::InvalidSelection)
    );
    assert_eq!(
        select_public_openapi(source, &["readA", "readA"], None),
        Err(OpenApiError::InvalidSelection)
    );
    assert_eq!(
        select_public_openapi(source, &["missing"], None),
        Err(OpenApiError::UnknownId)
    );
    assert_eq!(
        select_public_openapi(source, &["readA"], Some("http://public.example.org/api")),
        Err(OpenApiError::InvalidServer)
    );

    let oversized = vec![b' '; MAX_OPENAPI_BYTES + 1];
    assert_eq!(
        extract_public_openapi(&oversized, CONTRACT_URL, None),
        Err(OpenApiError::TooLarge)
    );
}

#[test]
fn response_links_only_target_operations_in_the_public_selection() {
    let links = json!({
        "lookup": {"operationId":"getItem","parameters":{"example":"$response.body#/id"}},
        "read": {"operationRef":"#/paths/~1items~1{id}/get"},
        "again": {"operationId":"createItem"},
        "shared": {"$ref":"#/components/links/get"},
        "elsewhere": {"operationRef":"https://other.example/openapi.json#/paths/~1x/get"}
    });
    let source = json!({
        "openapi":"3.1.0", "info":{"title":"Items","version":"1"},
        "paths":{
            "/items":{"post":{"operationId":"createItem","responses":{
                "201":{"description":"Created","links":links},
                "202":{"$ref":"#/components/responses/Accepted"}
            }}},
            "/items/{id}":{"get":{"operationId":"getItem","responses":{"200":{"description":"ok"}}}}
        },
        "components":{
            "responses":{"Accepted":{
                "description":"Accepted","links":{"follow":{"$ref":"#/components/links/get"}},
                "content":{"application/json":{"schema":{"const":{"links":links}}}}
            }},
            "links":{"get":{"$ref":"#/components/links/follow"},"follow":{
                "operationId":"getItem","requestBody":{"examples":["one"],"$ref":"literal"}
            }}
        }
    });
    let bytes = serde_json::to_vec(&source).unwrap();
    let subset = select_public_openapi(&bytes, &["createItem"], None).unwrap();
    let created = &subset["paths"]["/items"]["post"]["responses"]["201"];
    assert_eq!(
        created["links"],
        json!({"again":{"operationId":"createItem"}})
    );
    let accepted = &subset["components"]["responses"]["Accepted"];
    assert!(accepted.get("links").is_none());
    assert!(subset["components"].get("links").is_none());
    assert_eq!(
        accepted["content"]["application/json"]["schema"]["const"]["links"],
        links
    );
    let both = select_public_openapi(&bytes, &["createItem", "getItem"], None).unwrap();
    let published = &both["paths"]["/items"]["post"]["responses"]["201"]["links"];
    for name in ["lookup", "read", "again", "shared"] {
        assert_eq!(published[name], links[name]);
    }
    assert!(published.get("elsewhere").is_none());
    assert_eq!(both["components"], source["components"]);
}

#[test]
fn discriminator_mappings_keep_named_and_pointer_subtypes_and_check_targets() {
    let mut api = json!({
        "openapi":"3.1.0", "info":{"title":"Registry","version":"1"},
        "paths":{"/status":{"get":{"operationId":"status","responses":{
            "200":{"description":"ok","content":{"application/json":{"schema":{
                "$ref":"#/components/schemas/Record"
            }}}}
        }}}},
        "components":{"schemas":{
            "Record":{"type":"object","discriminator":{"propertyName":"kind","mapping":{
                "example":"#/components/schemas/Individual", "examples":"Household"
            }}},
            "Individual":{"allOf":[{"$ref":"#/components/schemas/Record"},{"type":"object"}]},
            "Household":{"properties":{"head":{"$ref":"#/components/schemas/Person"}}},
            "Person":{"type":"string"},
            "Private":{"type":"number"}
        }}
    });
    let select =
        |api: &Value| select_public_openapi(&serde_json::to_vec(api).unwrap(), &["status"], None);
    let subset = select(&api).unwrap();
    let schemas = &subset["components"]["schemas"];
    for name in ["Record", "Individual", "Household", "Person"] {
        assert_eq!(schemas[name], api["components"]["schemas"][name]);
    }
    assert!(schemas.get("Private").is_none());
    for missing in [
        "Missing",
        "#/components/schemas/Missing",
        "https://other.example/schema",
        "#/info",
    ] {
        api["components"]["schemas"]["Record"]["discriminator"]["mapping"]["example"] =
            json!(missing);
        assert!(select(&api).is_err());
        assert!(
            extract_public_openapi(&serde_json::to_vec(&api).unwrap(), CONTRACT_URL, None).is_err()
        );
    }
}

#[test]
fn schema_pointers_keep_their_dialect_and_refuse_unresolved_scopes() {
    let mut api = json!({
        "openapi":"3.1.0","info":{"title":"Status","version":"1"},
        "jsonSchemaDialect":"https://json-schema.org/draft/2020-12/schema",
        "paths":{"/status":{"get":{"operationId":"status","responses":{
            "200":{"description":"ok","content":{"application/json":{"schema":{
                "$dynamicRef":"#/components/schemas/Envelope"
            }}}}
        }}}},
        "components":{"schemas":{
            "Envelope":{"items":{"$dynamicRef":"#/components/schemas/Payload"}},
            "Payload":{"$id":"urn:example:payload","const":{"$dynamicRef":"data"}}
        }}
    });
    let select =
        |api: &Value| select_public_openapi(&serde_json::to_vec(api).unwrap(), &["status"], None);
    let projected = select(&api).unwrap();
    assert_eq!(projected["components"], api["components"]);
    assert_eq!(projected["jsonSchemaDialect"], api["jsonSchemaDialect"]);
    for unsupported in [
        json!({"$dynamicRef":"#/components/schemas/Missing"}),
        json!({"$dynamicRef":"#anchor"}),
        json!({"$dynamicRef":"https://other.example/schema"}),
        json!({"$id":"urn:example:scoped","items":{"$dynamicRef":"#/components/schemas/Payload"}}),
        json!({"$id":"urn:example:scoped","items":{"$ref":"#/components/schemas/Payload"}}),
        json!({"$recursiveRef":"#"}),
    ] {
        api["components"]["schemas"]["Envelope"] = unsupported;
        assert!(select(&api).is_err());
        assert!(
            extract_public_openapi(&serde_json::to_vec(&api).unwrap(), CONTRACT_URL, None).is_err()
        );
    }
}
