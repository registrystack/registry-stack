// SPDX-License-Identifier: Apache-2.0
//! Generate operator configuration and OpenAPI contracts from the wire types.

use crate::{
    http::*,
    runtime::{RuntimeConfig, ENVELOPE},
    Admission, Command, LookupPage, OwnRun, OwnRuns, Reference, Status, LOOKUP_REMEDY,
    MAX_JSON_BYTES, MAX_LOOKUP_CURSOR,
};
use registry_platform_hooks::HookEnvelope;
use registry_platform_yaml::{ExternalId, LocalId};
use schemars::JsonSchema;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn runtime() -> serde_json::Result<Value> {
    let mut doc = serde_json::to_value(schemars::schema_for!(RuntimeConfig))?;
    doc["$id"] =
        json!("https://id.registrystack.org/schemas/flow/runtime/runtime.v1alpha1.schema.json");
    doc["properties"]["apiVersion"] = json!({"type":"string","const":ENVELOPE.api_version});
    doc["properties"]["kind"] = json!({"type":"string","const":ENVELOPE.kind});
    doc["required"]
        .as_array_mut()
        .expect("required members")
        .extend([json!("apiVersion"), json!("kind")]);
    for key in ["service", "auditFile"] {
        doc["properties"][key]["pattern"] = json!("^/");
    }
    doc["properties"]["package"] =
        json!({"allOf":[{"$ref":"#/$defs/PackageConfig"},{"required":["expectedDigest"]}]});
    doc["properties"]["listener"]["description"] = json!(
        "Production accepts loopback-plaintext on loopback or operator-controlled-upstream behind a TLS terminator. Only container-private permits a wildcard bind. Development requires loopback."
    );
    doc["properties"]["authentication"] = json!({
        "unevaluatedProperties":false,
        "allOf":[{"$ref":"#/$defs/AuthenticationConfig"},
        {"required":["jwksSource"],"properties":{"jwksSource":{
            "type":"object", "additionalProperties":false,
            "required":["type","documentRef"],
            "properties":{"type":{"const":"static"},"documentRef":{"$ref":"#/$defs/SecretReference"}}
        },
            "callContext":{"$ref":"#/$defs/CallContextVerifierConfig",
                "description":"Verify Session's signed call context when present. If omitted, ignore Txn-Token, and no start names a person."
            },
            "actorKind":{"const":"service"},
            "clientActorKinds":{
                "propertyNames":{"$ref":"#/$defs/ExternalId"},
                "additionalProperties":{"const":"service"}
            }
        }},
        {"not":{"required":["actorKind","clientActorKinds"]}}]
    });
    doc["properties"]["database"] = json!({"unevaluatedProperties":false,
        "description":"Production requires separate runtime and migration logins on the same database. Only migrate and apply resolve the migration credential. Plaintext requires numeric loopback.",
        "allOf":[{"$ref":"#/$defs/DatabaseConfig"},
        {"properties":{"transport":{"enum":["loopback-plaintext","verified-tls"]}}}]});
    doc["$defs"]["ExternalId"] = serde_json::to_value(ExternalId::json_schema(
        &mut schemars::SchemaGenerator::default(),
    ))?;
    doc["properties"]["clients"]["propertyNames"] = json!({"$ref":"#/$defs/ExternalId"});
    doc["properties"]["clients"]["minProperties"] = json!(1);
    doc["$defs"]["ClientAccess"]["properties"]["scopes"]["propertyNames"] =
        json!({"$ref":"#/$defs/ExternalId"});
    doc["$defs"]["ClientAccess"]["properties"]["scopes"]["minProperties"] = json!(1);
    Ok(doc)
}

fn add<T: JsonSchema>(schemas: &mut Value, name: &str) -> serde_json::Result<()> {
    let mut item = serde_json::to_value(schemars::schema_for!(T))?;
    if let Some(fields) = item.as_object_mut() {
        fields.remove("$schema");
        if let Some(Value::Object(definitions)) = fields.remove("$defs") {
            for (key, value) in definitions {
                schemas[key] = value;
            }
        }
    }
    schemas[name] = item;
    Ok(())
}

fn openapi() -> serde_json::Result<Value> {
    use registry_platform_httputil::probe::{HEALTH_PATH, READY_PATH};

    let mut schemas = json!({});
    add::<Admission>(&mut schemas, "Admission")?;
    add::<Command>(&mut schemas, "Command")?;
    add::<Reference>(&mut schemas, "Reference")?;
    add::<LookupPage>(&mut schemas, "LookupPage")?;
    add::<Status>(&mut schemas, "Status")?;
    add::<OwnRun>(&mut schemas, "OwnRun")?;
    add::<OwnRuns>(&mut schemas, "OwnRuns")?;
    add::<ScheduleQuery>(&mut schemas, "ScheduleQuery")?;
    add::<crate::schedule::History>(&mut schemas, "ScheduleHistory")?;
    schemas["ScheduleHistory"]["properties"]["slots"]["maxItems"] = json!(crate::schedule::PAGE);
    add::<HookEnvelope>(&mut schemas, "HookEnvelope")?;
    add::<LocalId>(&mut schemas, "LocalId")?;
    let schemas: Value = serde_json::from_str(
        &schemas
            .to_string()
            .replace("#/$defs/", "#/components/schemas/"),
    )?;
    let mut doc = json!({
        "openapi":"3.1.0",
        "info":{"title":"Registry Flow","version":env!("CARGO_PKG_VERSION")},
        "security":[{"machine":[]}],
        "components":{"schemas":schemas,"securitySchemes":{
            "machine":{"type":"http","scheme":"bearer","bearerFormat":"JWT"},
            "signature":{"type":"apiKey","in":"header","name":"webhook-signature"}
        }},
        "paths":{}
    });
    let items = &mut doc["components"]["schemas"];
    let details = &mut items["OccurrenceSummary"]["properties"]["details"];
    details["maxProperties"] = json!(registry_flow_core::Bounds::LIMITS.requests);
    details["propertyNames"] = json!({"pattern":"^(hmac-)?sha256:[0-9a-f]{64}$"});
    items["StartInput"] = json!({"type":"object","description":"The exact typed input of this installed process. The principal is established by its signed token."});
    items["Wake"] = json!({"type":"object","additionalProperties":false,"required":["eventId"],
        "properties":{"eventId":{"type":"string","format":"uuid","description":"Delivery identity for an authorized hint. The host checks pending work at its owner."}}});
    let cursor = json!({"type":"string","minLength":1,"maxLength":MAX_LOOKUP_CURSOR,
        "description":"Opaque continuation for this caller, visibility and reference."});
    let mut request = items["Reference"].clone();
    request["title"] = json!("LookupRequest");
    request["properties"]["page"] = json!({"type":"object","additionalProperties":false,
        "description":"Supply an empty object for the first page. Omit page for the complete array.",
        "properties":{"cursor":cursor}});
    items["LookupRequest"] = request;
    let mut summary = items["Status"].clone();
    summary["title"] = json!("LookupSummary");
    summary["additionalProperties"] = json!(false);
    let fields = summary["properties"]
        .as_object_mut()
        .expect("status fields");
    fields.remove("output");
    fields.remove("occurrences");
    items["LookupSummary"] = summary;
    items["LookupPage"]["properties"]["items"] = json!({"type":"array","maxItems":crate::schedule::PAGE,
        "items":{"$ref":"#/components/schemas/LookupSummary"}});
    items["LookupPage"]["properties"]["nextCursor"] = cursor;
    items["LookupResult"] = json!({"type":"array","maxItems":crate::schedule::PAGE,
        "items":{"$ref":"#/components/schemas/Status"}});
    items["LookupResponse"] = json!({"oneOf":[{"$ref":"#/components/schemas/LookupResult"},
        {"$ref":"#/components/schemas/LookupPage"}]});
    items["OwnRuns"]["properties"]["items"]["maxItems"] = json!(crate::schedule::PAGE);
    items["OwnRuns"]["properties"]["nextCursor"] = json!({"type":"string","minLength":1,
        "maxLength":MAX_LOOKUP_CURSOR,"description":"Opaque continuation for this person. Present while there are older cases."});
    items["RunResponse"] = json!({"oneOf":[{"$ref":"#/components/schemas/Status"},
        {"$ref":"#/components/schemas/OwnRun"}]});
    items["Capabilities"] = json!({"type":"object","required":["project","version","packageDigest","bindingRevision","operations","eventTriggers","engineVersion","interpreterVersion"],
       "properties":{"project":{"type":"string"},"version":{"type":"string"},"packageDigest":{"type":"string"},"bindingRevision":{"type":"string"},"engineVersion":{"type":"string"},"interpreterVersion":{"type":"string"},"operations":{"type":"array","items":{"type":"string"}},"eventTriggers":{"type":"array","items":{"type":"string"}}}});
    items["Problem"] = json!({"type":"object","required":["type","title","status","code","detail","traceId"],
        "properties":{"type":{"type":"string","format":"uri"},"title":{"type":"string"},"status":{"type":"integer"},"code":{"type":"string"},"detail":{"type":"string"},"traceId":{"type":"string"},"fieldPath":{"type":"string"},"notAsked":{"type":"array","items":{"$ref":"#/components/schemas/NotAsked"}}}});
    for (path, id, body, result, status) in [
        (START, "startRun", Some("StartInput"), "Admission", "202"),
        (
            EVENT,
            "submitEvent",
            Some("HookEnvelope"),
            "Admission",
            "202",
        ),
        (HOOK, "acknowledgeHook", Some("HookEnvelope"), "", "204"),
        (
            LOOKUP,
            "lookupRuns",
            Some("LookupRequest"),
            "LookupResponse",
            "200",
        ),
        (OWN, "listOwnRuns", None, "OwnRuns", "200"),
        (STATUS, "getRun", None, "RunResponse", "200"),
        (
            SCHEDULE_HISTORY,
            "scheduleHistory",
            Some("ScheduleQuery"),
            "ScheduleHistory",
            "200",
        ),
        (COMMAND, "commandRun", Some("Command"), "Status", "200"),
        (WAKE, "wakeRun", Some("Wake"), "", "204"),
        (CAPABILITIES, "getCapabilities", None, "Capabilities", "200"),
        (METRICS, "getMetrics", None, "Metrics", "200"),
    ] {
        let mut op = json!({"operationId":id,"responses":{}});
        let mut params = Vec::new();
        if matches!(path, START | EVENT | HOOK) {
            params.push(json!({"name":if path==START{"flow"}else{"trigger"},"in":"path","required":true,"schema":{"$ref":"#/components/schemas/LocalId"}}));
        }
        if matches!(path, COMMAND | STATUS | WAKE) {
            params.push(json!({"name":"run","in":"path","required":true,"schema":{"type":"string","format":"uuid"}}));
        }
        if path == START {
            params.push(json!({"name":"Txn-Token","in":"header","required":false,"schema":{"type":"string"},
                "description":"Session's signed context for this exact call. For a client with pageCalls it is required and proves the person who calls and their roles. For another client it adds the signed-in person and grants no authority."}));
            params.push(json!({"name":"Idempotency-Key","in":"header","required":true,
                "schema":{"type":"string","minLength":1,"maxLength":registry_platform_httpsec::MAXIMUM_IDEMPOTENCY_KEY_BYTES,"pattern":"^[!-~]+$"}}));
        }
        if matches!(path, STATUS | OWN) {
            params.push(json!({"name":"Txn-Token","in":"header","required":path == OWN,"schema":{"type":"string"},
                "description":"Session's signed context for this exact call. A client with pageCalls needs it to prove the person who calls."}));
        }
        if path == OWN {
            params.push(json!({"name":"cursor","in":"query","required":false,
                "schema":{"type":"string","minLength":1,"maxLength":MAX_LOOKUP_CURSOR},
                "description":"nextCursor of the page before."}));
            op["description"] = json!(format!(
                "Only for a client with pageCalls. Returns the cases that the proven person started from a page, newest first, up to {} on a page and without output.",
                crate::schedule::PAGE));
        }
        if path == STATUS {
            op["description"] = json!("A client with pageCalls gets an OwnRun, and only for a case of the proven person. Every other client gets a Status.");
        }
        if matches!(path, EVENT | HOOK) {
            op["security"] = json!([{"signature":[]}]);
            for header in ["webhook-id", "webhook-timestamp"] {
                params.push(json!({"name":header,"in":"header","required":true,"schema":{"type":"string","minLength":1}}));
            }
        }
        if !params.is_empty() {
            op["parameters"] = json!(params);
        }
        if let Some(schema) = body {
            op["requestBody"] = json!({"required":true,"content":{"application/json":{"schema":{"$ref":format!("#/components/schemas/{schema}")}}}});
        }
        op["responses"][status] = if path == WAKE {
            json!({"description":"Hint accepted. Duplicate deliveries do not create new work."})
        } else if path == HOOK {
            json!({"description":"Durable admission with an empty handler answer"})
        } else if path == METRICS {
            json!({"description":"Current counts","content":{"text/plain":{"schema":{"type":"string"}}}})
        } else {
            json!({"description":if status=="202"{"Durable admission"}else{"Current permitted result"},
                "content":{"application/json":{"schema":{"$ref":format!("#/components/schemas/{result}")}}}})
        };
        for code in ["400", "401", "403", "404", "409", "422", "503"] {
            op["responses"][code] = json!({"description":"Request refused","content":{"application/problem+json":{"schema":{"$ref":"#/components/schemas/Problem"}}}});
        }
        if matches!(path, LOOKUP | STATUS | OWN) {
            for response in op["responses"]
                .as_object_mut()
                .expect("responses")
                .values_mut()
            {
                response["headers"]["Cache-Control"] =
                    json!({"schema":{"type":"string","const":"no-store"}});
            }
        }
        if path == LOOKUP {
            op["description"] = json!(format!(
                "Requires read-own or read-all. Without page, returns the complete array with permitted results, up to {} visible runs and {MAX_JSON_BYTES} JSON bytes. With page, returns live summaries ordered by admission time then run ID. Continue with nextCursor until absent. Open statusLink for a permitted result.",
                crate::schedule::PAGE));
            op["responses"]["422"]["description"] = json!(format!(
                "Invalid reference or cursor, or {} for an oversized array. {LOOKUP_REMEDY}",
                crate::Error::PageRequired
            ));
        }
        if path == START {
            op["responses"]["202"]["description"] = json!("Durable admission. A run keeps a person only when a verified Txn-Token names one and mayNamePerson or pageCalls allows it for the calling client. Otherwise the run has no applicant, and the audit record of the start says why a named person was not kept.");
            op["responses"]["400"]["description"] = json!(format!(
                "A missing, repeated or invalid Idempotency-Key returns {}. Malformed JSON returns {}. A Txn-Token that does not verify for this call returns {}.",
                crate::Error::IdempotencyKeyInvalid,
                crate::Error::Malformed,
                crate::Error::CallContextInvalid,
            ));
            op["responses"]["403"]["description"] = json!(format!(
                "Missing authority returns {}, also for a page call to a flow that no page may start. A flow with roles for its page returns {} to a person who holds none of them. A flow that gives something to the person who applied returns {} when the call names nobody, {} when this service may not name a person, {} when the context names a party the person acts for and {} when they signed in at an outside provider. A page call returns {} for every flow when its context names a party.",
                crate::Error::Denied,
                crate::Error::RoleRequired,
                crate::Error::PersonRequired,
                crate::Error::PersonNotAllowed,
                crate::Error::PersonActingFor,
                crate::Error::PersonExternal,
                crate::Error::PersonActingFor,
            ));
            op["responses"]["409"]["description"] = json!(format!(
                "Other content or another person under the same Idempotency-Key returns {}. On a page the key belongs to the person, so two people with one key get two runs. A Txn-Token that already started another run returns {}. Repeating a start with its own Idempotency-Key returns the same run, also with the same Txn-Token.",
                crate::Error::Conflict,
                crate::Error::ContextUsed,
            ));
            op["responses"]["422"]["description"] = json!(
                "The input does not fit this flow. When a declared field is missing or has a value outside its type, fieldPath names it, for example /level. A field inside a list is named without its row. No value is repeated."
            );
        }
        let method = if body.is_some() { "post" } else { "get" };
        doc["paths"][path][method] = op;
    }
    for (path, operation, status) in [
        (HEALTH_PATH, "health", "ok"),
        (READY_PATH, "ready", "ready"),
    ] {
        let headers = json!({"Cache-Control":{"schema":{"type":"string","const":"no-store"}}});
        let mut responses = json!({"200":{
            "description":"Probe succeeded",
            "headers":headers,
            "content":{"application/json":{"schema":{
                "type":"object","additionalProperties":false,"required":["status"],
                "properties":{"status":{"type":"string","const":status}}
            }}}
        }});
        if path == READY_PATH {
            responses["200"]["content"]["application/json"]["schema"]["properties"]
                ["connections"] = json!({
                "type":"string","const":"incomplete",
                "description":"Present while the steps of at least one connection wait, because its owner has not passed its first check. All other steps go on."
            });
            responses["503"] = json!({
                "description":"The active deployment or audit destination is unavailable",
                "headers":headers,
                "content":{"application/problem+json":{"schema":{"$ref":"#/components/schemas/Problem"}}}
            });
        }
        doc["paths"][path]["get"] = json!({
            "operationId":operation,"security":[],"responses":responses
        });
    }
    Ok(doc)
}

pub fn documents() -> serde_json::Result<BTreeMap<String, Vec<u8>>> {
    let mut result = BTreeMap::new();
    for (name, doc) in [
        ("registry-flow.openapi.json", openapi()?),
        ("runtime/runtime.v1alpha1.schema.json", runtime()?),
    ] {
        let mut bytes = serde_json::to_vec_pretty(&doc)?;
        bytes.push(b'\n');
        result.insert(name.to_string(), bytes);
    }
    Ok(result)
}
