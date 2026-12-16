// SPDX-License-Identifier: Apache-2.0

//! The compiled contract document: the concrete OpenAPI 3.1 description of
//! one deployment's facade, assembled from the bound pairs of a checked
//! workspace. One
//! concrete operation per bound (profile operation, record type) pair, the
//! record type substituted into its path parameter, and nothing for an
//! operation no binding binds. Assembly is pure over the parsed profile and
//! project: no clocks, no host values, no file paths, so the same authored
//! bytes always compile to the same document bytes and the file's diff is
//! the contract review.

use registry_adapter::engine::effective_contract::{
    PIN_PROBLEM_CODE, REQUEST_ID_PATTERN, UNAVAILABLE_PROBLEM_CODE,
};
use registry_adapter_core::{
    derive_binding_accepted_schema, derive_binding_result_schema, derive_operation_request_schema,
    derive_problem_envelope_schema, facade_path_shape, resolve_problem, AdapterProfile,
    AdapterProject, Binding, ErrorClass, HttpMethod, ParameterizedPart, ProfileOperation,
    RecordField, FIXED_FACADE_PROBLEM_RESPONSES,
};
use registry_platform_yaml::Diagnostic;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The OpenAPI version every compiled contract declares.
const OPENAPI_VERSION: &str = "3.1.0";

/// Explicit boolean extension on a compiled read-only `POST` operation so
/// downstream clients classify it as a read rather than a mutation.
const READ_ONLY_OPERATION_EXTENSION: &str = "x-registry-adapter-readOnly";

pub(crate) type ConsultationSchema = registry_adapter::govstack::consultation::OpenApiSchema;

pub(crate) fn assemble_consultation(
    project: &AdapterProject,
    schemas: &BTreeMap<String, ConsultationSchema>,
) -> Result<Value, Vec<Diagnostic>> {
    registry_adapter::govstack::consultation::assemble_openapi(project, schemas).map_err(|errors| {
        errors
            .into_iter()
            .map(|error| assembly_refusal(error.code, error.message))
            .collect()
    })
}

/// The one security scheme a compiled contract names: a bearer token, the
/// shape the Base Registry Engine's generated contracts serve. No scopes
/// are enumerated in v1.
fn bearer_scheme() -> Value {
    json!({
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": "JWT",
    })
}

/// The description every success response carries. The response's schema is
/// the profile's envelope for the bound record type; the text stays generic
/// because the schema already says exactly what the body is.
const SUCCESS_DESCRIPTION: &str = "The operation's response envelope for the bound record type.";

/// One caller-status contract shared by every record binding of its original
/// profile operation. Source identifiers and new authorization names never
/// enter this document.
struct AsyncStatusDocument {
    operation: String,
    responses: Map<String, Value>,
    terminal_status: String,
    terminal_schemas: Vec<Value>,
}

/// Assemble the deployment's concrete OpenAPI document. Errors are
/// value-free findings; the caller refuses the compile on any of them
/// instead of writing a document.
pub(crate) fn assemble(
    profile: &AdapterProfile,
    project: &AdapterProject,
) -> Result<Value, Vec<Diagnostic>> {
    let parts: Vec<ParameterizedPart> = profile.parameterized_parts.iter().cloned().collect();
    let mut findings = Vec::new();
    let mut paths = Map::new();
    let mut statuses: BTreeMap<String, AsyncStatusDocument> = BTreeMap::new();
    for binding in project.bindings.iter() {
        let Some(operation) = profile.operations.get(binding.operation.as_str()) else {
            findings.push(assembly_refusal(
                "adapterctl.compile.operation-missing",
                &format!(
                    "the binding names operation {}, which the profile does not declare",
                    binding.operation.as_str()
                ),
            ));
            continue;
        };
        let record_type = binding.record_type.as_str();
        let substituted = record_type_parameter(operation);
        let concrete = profile.published_operation_path(
            operation,
            concrete_path(&operation.path, substituted, record_type),
        );
        let method = openapi_method(operation.method);
        let path_item = paths
            .entry(concrete.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        if path_item.get(&method).is_some() {
            findings.push(assembly_refusal(
                "adapterctl.compile.path-collision",
                &format!("two bound operations compile to {method} {concrete}"),
            ));
            continue;
        }
        let mut response = match derive_binding_result_schema(profile, project, binding) {
            Ok(schema) => schema,
            Err(reason) => {
                findings.push(derivation_refusal(binding, &reason));
                continue;
            }
        };
        unpin_parameterized_parts(&mut response, &parts);
        let fields: &[RecordField] = &project
            .record_types
            .get(record_type)
            .expect("the derivation resolved the binding's record type")
            .fields;
        let mut members = Map::new();
        members.insert(
            "operationId".to_owned(),
            json!(format!("{}.{}", operation.id.as_str(), record_type)),
        );
        if operation.method == HttpMethod::Post && operation.read_only {
            members.insert(READ_ONLY_OPERATION_EXTENSION.to_owned(), json!(true));
        }
        let mut parameters = operation_parameters(profile, operation, binding, fields, substituted);
        if !operation.is_read() {
            parameters.push(idempotency_key_parameter());
        }
        parameters.push(contract_pin_parameter());
        members.insert("parameters".to_owned(), Value::Array(parameters));
        if operation.request_envelope.is_some() {
            match derive_operation_request_schema(profile, project, binding) {
                Ok(mut request) => {
                    unpin_parameterized_parts(&mut request, &parts);
                    members.insert(
                        "requestBody".to_owned(),
                        json!({
                            "content": {"application/json": {"schema": request}},
                            "required": true,
                        }),
                    );
                }
                Err(reason) => {
                    findings.push(derivation_refusal(binding, &reason));
                    continue;
                }
            }
        }
        let mut responses = Map::new();
        responses.insert(
            success_status(operation).to_string(),
            json!({
                "description": SUCCESS_DESCRIPTION,
                "content": {"application/json": {"schema": response}},
            }),
        );
        for (status, error) in problem_responses(profile) {
            responses.entry(status).or_insert(error);
        }
        insert_protocol_response(
            &mut responses,
            "412",
            "The effective contract pin was wrong or repeated.",
            "ContractPreconditionProblem",
        );
        insert_protocol_response(
            &mut responses,
            "503",
            "The Adapter could not durably record or verify protocol readiness.",
            "ContractUnavailableProblem",
        );
        if let Some(completion) = &operation.async_completion {
            let mut accepted = match derive_binding_accepted_schema(profile, project, binding) {
                Ok(schema) => schema,
                Err(reason) => {
                    findings.push(derivation_refusal(binding, &reason));
                    continue;
                }
            };
            unpin_parameterized_parts(&mut accepted, &parts);
            responses.insert(
                "202".to_owned(),
                json!({
                    "description": "The accepted write's profile-owned status link and expiry.",
                    "content": {"application/json": {"schema": accepted}},
                }),
            );
            let terminal_status = success_status(operation).to_string();
            let terminal_schema =
                responses[&terminal_status]["content"]["application/json"]["schema"].clone();
            let path = completion.status_path.as_str().to_owned();
            match statuses.get_mut(&path) {
                Some(status) if status.operation != operation.id.as_str() => {
                    findings.push(assembly_refusal(
                        "adapterctl.compile.path-collision",
                        "different asynchronous operations declare the same status path",
                    ));
                }
                Some(status) => {
                    if !status.terminal_schemas.contains(&terminal_schema) {
                        status.terminal_schemas.push(terminal_schema);
                    }
                }
                None => {
                    // The status GET answers the write's terminal replay,
                    // its pending 202, and the shared protocol and profile
                    // problems; it has no body, so the write's
                    // request-body problems never apply.
                    let mut status_responses = responses.clone();
                    status_responses.remove("413");
                    status_responses.remove("415");
                    statuses.insert(
                        path,
                        AsyncStatusDocument {
                            operation: operation.id.as_str().to_owned(),
                            responses: status_responses,
                            terminal_status,
                            terminal_schemas: vec![terminal_schema],
                        },
                    );
                }
            }
        }
        members.insert("responses".to_owned(), Value::Object(responses));
        members.insert("security".to_owned(), json!([{"bearerAuth": []}]));
        let Some(path_object) = path_item.as_object_mut() else {
            unreachable!("the path item was inserted as an object");
        };
        path_object.insert(method, Value::Object(members));
    }
    let well_known_path = registry_adapter::engine::effective_contract::WELL_KNOWN_PATH;
    for (path, mut status) in statuses {
        let shape = facade_path_shape(&path);
        if shape == facade_path_shape(well_known_path)
            || paths
                .keys()
                .any(|ordinary| facade_path_shape(ordinary) == shape)
        {
            findings.push(assembly_refusal(
                "adapterctl.compile.path-collision",
                "an asynchronous status path collides with another facade route",
            ));
            continue;
        }
        if status.terminal_schemas.len() > 1 {
            status.responses[&status.terminal_status]["content"]["application/json"]["schema"] =
                json!({"anyOf": status.terminal_schemas});
        }
        paths.insert(path, json!({
            "get": {
                "operationId": format!("{}.status", status.operation),
                "description": "Read the accepted write's result under the initiating operation's current authorization.",
                "parameters": [
                    {"name":"statusId", "in":"path", "required":true,
                     "schema":{"type":"string", "pattern":REQUEST_ID_PATTERN}},
                    contract_pin_parameter(),
                ],
                "responses": status.responses,
                "security": [{"bearerAuth": []}],
            }
        }));
    }
    for (reserved, route) in [
        (registry_platform_httputil::probe::HEALTH_PATH, "health"),
        (registry_platform_httputil::probe::READY_PATH, "ready"),
    ] {
        if paths.contains_key(reserved) {
            findings.push(assembly_refusal(
                "adapterctl.compile.reserved-path",
                &format!("an authored operation collides with the Adapter {route} route"),
            ));
        }
    }
    if paths.contains_key(well_known_path) {
        findings.push(assembly_refusal(
            "adapterctl.compile.reserved-path",
            "an authored operation collides with the Adapter effective-contract route",
        ));
    } else {
        paths.insert(
            well_known_path.to_owned(),
            json!({
            "get": {
                "operationId": "adapter-effective-contract",
                "parameters": [],
                "responses": {
                    "200": {
                        "description": "The loaded gateway contract and current Adapter readiness.",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/EffectiveContract"}
                            }
                        }
                    },
                    "400": profile_problem_response("The call context is invalid."),
                    "401": profile_problem_response("The machine caller was not authenticated."),
                    "403": profile_problem_response("The authenticated caller is not admitted."),
                    "503": {
                        "description": "The Adapter could not verify protocol readiness.",
                        "content": {
                            "application/problem+json": {
                                "schema": {"$ref": "#/components/schemas/ContractUnavailableProblem"}
                            }
                        }
                    }
                },
                "security": [{"bearerAuth": []}]
            }
            }),
        );
    }

    let mut schemas = Map::new();
    match derive_problem_envelope_schema(profile) {
        Ok(mut problem) => {
            unpin_parameterized_parts(&mut problem, &parts);
            schemas.insert("Problem".to_owned(), problem);
        }
        Err(reason) => findings.push(assembly_refusal(
            "adapterctl.compile.derivation-failed",
            &format!("the problem envelope cannot be derived: {reason}"),
        )),
    }
    schemas.insert(
        "ContractPreconditionProblem".to_owned(),
        protocol_problem_schema(
            PIN_PROBLEM_CODE,
            412,
            "Effective contract precondition failed",
        ),
    );
    schemas.insert(
        "ContractUnavailableProblem".to_owned(),
        protocol_problem_schema(
            UNAVAILABLE_PROBLEM_CODE,
            503,
            "Effective contract unavailable",
        ),
    );
    schemas.insert(
        "EffectiveContract".to_owned(),
        runtime_contract_component_schema(),
    );

    if !findings.is_empty() {
        return Err(findings);
    }
    Ok(json!({
        "components": {
            "schemas": Value::Object(schemas),
            "securitySchemes": {"bearerAuth": bearer_scheme()},
        },
        "info": {
            "title": project.project.id.as_str(),
            "version": project.project.version,
        },
        "openapi": OPENAPI_VERSION,
        "paths": Value::Object(paths),
    }))
}

fn runtime_contract_component_schema() -> Value {
    let mut schema = registry_adapter::engine::effective_contract::schema();
    if let Some(object) = schema.as_object_mut() {
        object.remove("$id");
        let required = object
            .get_mut("required")
            .and_then(Value::as_array_mut)
            .expect("the effective-contract schema has a required list");
        if !required.iter().any(|member| member == "readiness") {
            required.push(json!("readiness"));
        }
    }
    rebase_effective_contract_refs(&mut schema);
    schema
}

fn contract_pin_parameter() -> Value {
    json!({
        "name": registry_adapter::engine::effective_contract::PIN_HEADER,
        "in": "header",
        "required": false,
        "description": "Optional whole effective-contract digest pin. A wrong or repeated header is refused with HTTP 412 before the request body or source is read.",
        "schema": {
            "type": "string",
            "pattern": "^sha256:[0-9a-f]{64}$",
        },
    })
}

fn idempotency_key_parameter() -> Value {
    json!({
        "name": "Idempotency-Key",
        "in": "header",
        "required": true,
        "description": "Caller-supplied idempotency key identifying one exact write request.",
        "schema": {
            "type": "string",
            "minLength": 1,
            "maxLength": registry_adapter::engine::exchange::MAX_IDEMPOTENCY_KEY_BYTES,
        },
    })
}

fn rebase_effective_contract_refs(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            if let Some(Value::String(reference)) = object.get_mut("$ref") {
                if let Some(pointer) = reference.strip_prefix("#/") {
                    *reference = format!("#/components/schemas/EffectiveContract/{pointer}");
                }
            }
            object.values_mut().for_each(rebase_effective_contract_refs);
        }
        Value::Array(items) => items.iter_mut().for_each(rebase_effective_contract_refs),
        _ => {}
    }
}

fn protocol_problem_schema(code: &str, status: u16, title: &str) -> Value {
    json!({
        "type": "object",
        "properties": {
            "code": {"const": code},
            "status": {"const": status},
            "title": {"const": title},
            "requestId": {
                "type": "string",
                "minLength": 32,
                "maxLength": 32,
                "pattern": REQUEST_ID_PATTERN,
            },
        },
        "required": ["code", "status", "title", "requestId"],
        "additionalProperties": false,
    })
}

fn insert_protocol_response(
    responses: &mut Map<String, Value>,
    status: &str,
    description: &str,
    schema: &str,
) {
    let protocol_ref = json!({"$ref": format!("#/components/schemas/{schema}")});
    let response = responses
        .entry(status.to_owned())
        .or_insert_with(|| json!({"description": description, "content": {}}));
    let Some(content) = response.get_mut("content").and_then(Value::as_object_mut) else {
        return;
    };
    let merged = match content
        .get("application/problem+json")
        .and_then(|media| media.get("schema"))
        .cloned()
    {
        Some(existing) if existing == protocol_ref => protocol_ref,
        Some(existing) => json!({"anyOf": [existing, protocol_ref]}),
        None => protocol_ref,
    };
    content.insert(
        "application/problem+json".to_owned(),
        json!({"schema": merged}),
    );
}

/// The document's bytes: pretty JSON with sorted keys and a trailing
/// newline, so the file's diff is the contract review.
pub(crate) fn render(document: &Value) -> String {
    let mut rendered =
        serde_json::to_string_pretty(&sorted_keys(document)).expect("a Value serializes");
    rendered.push('\n');
    rendered
}

/// Recursively sort an object's members by key, so the rendered bytes are
/// the same whatever iteration order the in-memory maps carry: a build
/// with `serde_json/preserve_order` enabled anywhere in its graph inserts
/// members in construction order, while the default stores them sorted.
/// Arrays keep their order; only member names sort.
fn sorted_keys(value: &Value) -> Value {
    match value {
        Value::Object(members) => {
            let mut sorted: Vec<(String, Value)> = members
                .iter()
                .map(|(key, member)| (key.clone(), sorted_keys(member)))
                .collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(sorted_keys).collect()),
        scalar => scalar.clone(),
    }
}

/// The path parameter the bound record type substitutes into: the
/// operation's declared `recordTypeParameter`, which the profile checks
/// require to be one of its `pathParameters`. The concrete path carries the
/// record type in that parameter's place and the remaining declared
/// parameters stay templated.
fn record_type_parameter(operation: &ProfileOperation) -> Option<&str> {
    operation
        .path_parameters
        .iter()
        .find(|name| name.as_str() == operation.record_type_parameter.as_str())
        .map(|name| name.as_str())
}

/// The success status the compiled contract answers with: the operation's
/// declared `successStatus`, two hundreds only (CFG-QTY-4).
fn success_status(operation: &ProfileOperation) -> u32 {
    operation.async_completion.as_ref().map_or_else(
        || operation.success_status.get(),
        |completion| completion.completed_status.get(),
    )
}

/// The OpenAPI method name of a facade method.
fn openapi_method(method: HttpMethod) -> String {
    // The wire form is uppercase (`GET`); OpenAPI path item keys are
    // lowercase.
    match method {
        HttpMethod::Get => "get",
        HttpMethod::Post => "post",
        HttpMethod::Put => "put",
        HttpMethod::Patch => "patch",
    }
    .to_owned()
}

/// The concrete path of one bound operation: the record type substituted
/// into the record-type parameter's placeholder by the rule the listener and
/// the checks share, every other part kept as declared.
fn concrete_path(path: &str, parameter: Option<&str>, record_type: &str) -> String {
    match parameter {
        Some(parameter) => {
            registry_adapter_core::concrete_facade_path(path, parameter, record_type)
        }
        None => path.to_owned(),
    }
}

/// The operation's OpenAPI parameters: the remaining declared path
/// parameters in their declared order, then the query parameters, the
/// binding's declared filters beside the profile's pagination, sorted by
/// name. The record-type parameter is substituted into the path, so it
/// emits no parameter. A read carried over POST takes its pagination and
/// filters in the request body, and the runtime refuses a query string on
/// it, so such an operation declares no query parameter.
fn operation_parameters(
    profile: &AdapterProfile,
    operation: &ProfileOperation,
    binding: &Binding,
    fields: &[RecordField],
    substituted: Option<&str>,
) -> Vec<Value> {
    let mut parameters = Vec::new();
    for name in operation.path_parameters.iter() {
        if Some(name.as_str()) == substituted {
            continue;
        }
        parameters.push(json!({
            "name": profile.published_path_parameter(operation, name.as_str()),
            "in": "path",
            "required": true,
            "schema": {"type": "string"},
        }));
    }
    if operation.read_only {
        return parameters;
    }
    let mut query = Vec::new();
    if let Some(pagination) = &operation.pagination {
        query.push(json!({
            "name": pagination.cursor_parameter.as_str(),
            "in": "query",
            "required": false,
            "schema": {"type": "string"},
        }));
        query.push(json!({
            "name": pagination.page_size_parameter.as_str(),
            "in": "query",
            "required": false,
            "schema": {
                "type": "integer",
                "minimum": pagination.page_size_minimum.get(),
                "maximum": pagination.page_size_maximum.get(),
            },
        }));
    }
    // A declared filter names a declared field (the project checks require
    // it), so the field's declared type types the parameter; fields with no
    // declared filter stay out of the contract.
    let declared: Vec<&RecordField> = fields
        .iter()
        .filter(|field| binding.filters.iter().any(|name| name == &field.name))
        .collect();
    query.extend(filter_parameters(&declared));
    query.sort_by_key(|parameter| parameter["name"].as_str().unwrap_or_default().to_owned());
    parameters.extend(query);
    parameters
}

/// The typed equality query parameters of a search binding's declared
/// filter fields: one required parameter per field, typed by the field's
/// declared type, in the record type's declared field order.
fn filter_parameters(fields: &[&RecordField]) -> Vec<Value> {
    fields
        .iter()
        .map(|field| {
            json!({
                "name": field.name.as_str(),
                "in": "query",
                "required": true,
                "schema": field_schema(field.r#type),
            })
        })
        .collect()
}

/// The OpenAPI schema of one declared record field. The closed mapping of
/// the declared field types; core owns the envelope-side twin of this
/// table, which the derived schemas already carry.
fn field_schema(field_type: registry_adapter_core::RecordFieldType) -> Value {
    match field_type {
        registry_adapter_core::RecordFieldType::String => json!({"type": "string"}),
        registry_adapter_core::RecordFieldType::Integer => json!({"type": "integer"}),
        registry_adapter_core::RecordFieldType::Decimal => json!({"type": "number"}),
        registry_adapter_core::RecordFieldType::Boolean => json!({"type": "boolean"}),
        registry_adapter_core::RecordFieldType::Date => json!({"type": "string", "format": "date"}),
        registry_adapter_core::RecordFieldType::DateTime => {
            json!({"type": "string", "format": "date-time"})
        }
    }
}

fn profile_problem_response(description: &str) -> Value {
    json!({
        "description": description,
        "content": {
            "application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}
        },
    })
}

/// Problems sharing a status share one response. The first problem at
/// each authored status supplies its description.
fn problem_responses(profile: &AdapterProfile) -> Map<String, Value> {
    let mut responses = Map::new();
    for problem in profile.problems.iter() {
        responses
            .entry(problem.status.get().to_string())
            .or_insert_with(|| profile_problem_response(&problem.title));
    }
    // Call context refusals keep the profile's problem but override its
    // default status on both bound operations and their status GETs.
    for fixed in FIXED_FACADE_PROBLEM_RESPONSES {
        if matches!(
            fixed.class,
            ErrorClass::FacadeInvalidRequest | ErrorClass::FacadeForbidden
        ) {
            if let Some(problem) = resolve_problem(profile, fixed.class) {
                responses
                    .entry(fixed.status.to_string())
                    .or_insert_with(|| profile_problem_response(&problem.title));
            }
        }
    }
    responses
}

/// Type a parameterized part's member as a plain string, recursively.
///
/// A part member (`parameterizedParts`, e.g. `meta.registryId`)
/// carries the part name itself as stand-in literal text in the envelope
/// template, which the core derivation renders as a string const. The
/// compiled contract cannot know the deployment's value, so the const is
/// dropped and the member stays a string. That core emits the const at all
/// is a reported core gap; this walk is the interim correction.
fn unpin_parameterized_parts(schema: &mut Value, parts: &[ParameterizedPart]) {
    let Some(object) = schema.as_object_mut() else {
        if let Value::Array(items) = schema {
            for item in items {
                unpin_parameterized_parts(item, parts);
            }
        }
        return;
    };
    for (key, member) in object.iter_mut() {
        if key == "properties" {
            let Some(properties) = member.as_object_mut() else {
                continue;
            };
            for (name, property) in properties.iter_mut() {
                let is_part = parts.iter().any(|part| part.name.as_str() == name);
                if is_part {
                    if let Some(property_object) = property.as_object_mut() {
                        if property_object.get("type") == Some(&Value::from("string")) {
                            property_object.remove("const");
                        }
                    }
                }
                unpin_parameterized_parts(property, parts);
            }
        } else {
            unpin_parameterized_parts(member, parts);
        }
    }
}

/// One assembly refusal finding.
fn assembly_refusal(code: &str, message: &str) -> Diagnostic {
    Diagnostic::error(
        code,
        "/paths",
        message.to_owned(),
        "Repair the authored profile and project, then compile again.",
    )
}

/// One derivation refusal finding for a binding.
fn derivation_refusal(binding: &Binding, reason: &str) -> Diagnostic {
    Diagnostic::error(
        "adapterctl.compile.derivation-failed",
        format!("/bindings/{}", binding.id.as_str()),
        format!("the binding's envelope schema cannot be derived: {reason}"),
        "Repair the envelope templates in the pinned profile, then compile again.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_adapter_core::RecordType;
    use serde_json::json;

    const GET_ENVELOPE: &str =
        r#"{"case": {{record}}, "meta": {"registryIdentifier": "registryIdentifier"}}"#;
    const FIND_ENVELOPE: &str = r#"{"cases": {{records}}}"#;
    const FIND_REQUEST: &str = r#"{"query": {{record}}}"#;
    const PROBLEM_ENVELOPE: &str = r#"{"family": "{{problemCode}}"}"#;
    const PINNED_DIGEST: &str =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// One profile with a read, a paginated search, and no parts beyond
    /// the one the envelope exercises.
    fn profile() -> AdapterProfile {
        serde_json::from_value(profile_value()).expect("the profile decodes")
    }

    /// The JSON of [`profile`], for tests that vary one declared field.
    fn profile_value() -> Value {
        json!({
            "id": "case-api",
            "version": "1",
            "operations": [
                {
                    "id": "cases-get",
                    "method": "GET",
                    "path": "/v2/cases/{type}/{case_id}",
                    "pathParameters": ["type", "case_id"],
                    "recordTypeParameter": "type",
                    "recordIdParameter": "case_id",
                    "responseEnvelope": GET_ENVELOPE,
                },
                {
                    "id": "cases-find",
                    "method": "POST",
                    "path": "/v2/cases/{type}",
                    "pathParameters": ["type"],
                    "recordTypeParameter": "type",
                    "requestEnvelope": FIND_REQUEST,
                    "responseEnvelope": FIND_ENVELOPE,
                    "pagination": {
                        "cursorParameter": "pageStateToken",
                        "pageSizeParameter": "maxResults",
                        "pageSizeMinimum": 10,
                        "pageSizeMaximum": 500,
                    },
                },
            ],
            "problems": [
                {
                    "code": "cases.missing",
                    "status": 404,
                    "title": "No case answers the request.",
                    "classes": ["outcome.not-found"],
                },
                {
                    "code": "cases.changed",
                    "status": 409,
                    "title": "The case changed since it was read.",
                    "classes": ["outcome.conflict"],
                },
                {
                    "code": "cases.gone",
                    "status": 404,
                    "title": "A second code with the same status.",
                    "classes": ["facade.not-found"],
                },
            ],
            "problemEnvelope": PROBLEM_ENVELOPE,
            "parameterizedParts": [
                {
                    "name": "registryIdentifier",
                    "description": "the registry this deployment serves",
                },
            ],
        })
    }

    /// One project over that profile, with the given bindings.
    fn project(bindings: Value) -> AdapterProject {
        project_of_record_type("case", bindings)
    }

    /// [`project`] with its one record type named `record_type`.
    fn project_of_record_type(record_type: &str, bindings: Value) -> AdapterProject {
        serde_json::from_value(json!({
            "project": {"id": "case-deployment", "version": "1"},
            "profile": {"id": "case-api", "version": "1", "digest": PINNED_DIGEST},
            "pack": {"id": "case-api-pack", "version": "1", "digest": PINNED_DIGEST},
            "recordTypes": [
                {
                    "name": record_type,
                    "fields": [
                        {"name": "case_type", "type": "string", "required": true},
                        {"name": "severity", "type": "integer"},
                        {"name": "opened_on", "type": "date"},
                    ],
                },
            ],
            "templatedRoutes": [],
            "bindings": bindings,
            "accessProfiles": [],
        }))
        .expect("the project decodes")
    }

    fn both_bindings() -> Value {
        json!([
            {
                "id": "case-get",
                "operation": "cases-get",
                "recordType": "case",
                "route": "case-find",
                "maximumUpstreamCalls": 4,
            },
            {
                "id": "case-find",
                "operation": "cases-find",
                "recordType": "case",
                "route": "case-find",
                "maximumUpstreamCalls": 11,
            },
        ])
    }

    /// The bound pairs compile to concrete operations: the record type
    /// substituted into the first path parameter's segment, the remaining
    /// declared parameters kept, the operationId names the pair, and the
    /// write carries its request body.
    #[test]
    fn bound_pairs_compile_to_concrete_operations() {
        let document = assemble(&profile(), &project(both_bindings())).expect("the assembly runs");
        let get = &document["paths"]["/v2/cases/case/{case_id}"]["get"];
        assert_eq!(get["operationId"], "cases-get.case");
        assert_eq!(
            get["parameters"],
            json!([
                {
                    "name": "case_id",
                    "in": "path",
                    "required": true,
                    "schema": {"type": "string"},
                },
                contract_pin_parameter(),
            ])
        );
        assert_eq!(get["responses"]["200"]["description"], SUCCESS_DESCRIPTION);
        assert_eq!(
            get["responses"]["412"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ContractPreconditionProblem"
        );
        assert_eq!(
            get["responses"]["503"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ContractUnavailableProblem"
        );
        assert_eq!(
            get["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["case"]
                ["properties"]["case_type"],
            json!({"type": "string"})
        );
        assert_eq!(get["security"], json!([{"bearerAuth": []}]));
        assert!(get.get("requestBody").is_none());
        assert!(get.get(READ_ONLY_OPERATION_EXTENSION).is_none());

        let find = &document["paths"]["/v2/cases/case"]["post"];
        assert_eq!(find["operationId"], "cases-find.case");
        assert!(find.get(READ_ONLY_OPERATION_EXTENSION).is_none());
        assert_eq!(
            find["requestBody"]["content"]["application/json"]["schema"]["properties"]["query"]
                ["properties"]["case_type"],
            json!({"type": "string"})
        );
        assert_eq!(find["requestBody"]["required"], json!(true));
        assert_eq!(
            find["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
                ["cases"]["items"]["properties"]["severity"],
            json!({"type": "integer"})
        );
        assert_eq!(document["openapi"], OPENAPI_VERSION);
        assert_eq!(
            document["info"],
            json!({"title": "case-deployment", "version": "1"})
        );
        assert_eq!(
            document["components"]["securitySchemes"]["bearerAuth"],
            bearer_scheme()
        );
        assert_eq!(
            document["components"]["schemas"]["Problem"],
            json!({
                "type": "object",
                "properties": {"family": {"type": "string"}},
                "required": ["family"],
                "additionalProperties": false,
            })
        );
        assert_eq!(
            document["components"]["schemas"]["ContractPreconditionProblem"]["properties"]["code"]
                ["const"],
            PIN_PROBLEM_CODE
        );
        assert_eq!(
            document["components"]["schemas"]["ContractPreconditionProblem"]["properties"]
                ["status"]["const"],
            412
        );
        assert_eq!(
            document["components"]["schemas"]["ContractUnavailableProblem"]["properties"]["code"]
                ["const"],
            UNAVAILABLE_PROBLEM_CODE
        );
        assert_eq!(
            document["components"]["schemas"]["ContractUnavailableProblem"]["properties"]["status"]
                ["const"],
            503
        );
        assert_eq!(
            document["components"]["schemas"]["ContractPreconditionProblem"]["properties"]
                ["requestId"]["pattern"],
            REQUEST_ID_PATTERN
        );
        let contract = &document["paths"]
            [registry_adapter::engine::effective_contract::WELL_KNOWN_PATH]["get"];
        assert_eq!(
            contract["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/EffectiveContract"
        );
        assert_eq!(
            contract["responses"]["401"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/Problem"
        );
        assert_eq!(
            contract["responses"]["503"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/ContractUnavailableProblem"
        );
        let embedded = &document["components"]["schemas"]["EffectiveContract"];
        assert!(embedded.get("$id").is_none());
        assert_eq!(
            embedded["properties"]["contract"]["$ref"],
            "#/components/schemas/EffectiveContract/$defs/contract"
        );
        assert!(embedded["required"]
            .as_array()
            .expect("required members")
            .iter()
            .any(|member| member == "readiness"));
    }

    /// The pagination parameters carry the profile's names and bounds, in
    /// name order beside the path parameters.
    #[test]
    fn pagination_parameters_carry_the_profile_names_and_bounds() {
        let document = assemble(&profile(), &project(both_bindings())).expect("the assembly runs");
        let parameters = &document["paths"]["/v2/cases/case"]["post"]["parameters"];
        assert_eq!(
            parameters,
            &json!([
                {
                    "name": "maxResults",
                    "in": "query",
                    "required": false,
                    "schema": {"type": "integer", "minimum": 10, "maximum": 500},
                },
                {
                    "name": "pageStateToken",
                    "in": "query",
                    "required": false,
                    "schema": {"type": "string"},
                },
                idempotency_key_parameter(),
                contract_pin_parameter(),
            ]),
            "the query parameters sort by name"
        );
    }

    /// A read over POST carries its pagination and filters in the request
    /// body, declares no query or write-key parameters, and marks the
    /// operation read-only explicitly.
    #[test]
    fn a_read_over_post_declares_no_query_parameters() {
        let mut profile = profile_value();
        profile["operations"][1]["readOnly"] = json!(true);
        let profile: AdapterProfile = serde_json::from_value(profile).expect("the profile decodes");
        let document = assemble(&profile, &project(both_bindings())).expect("the assembly runs");
        let post = &document["paths"]["/v2/cases/case"]["post"];
        assert_eq!(
            post["parameters"],
            json!([contract_pin_parameter()]),
            "the cursor and page size travel in the body"
        );
        assert_eq!(post[READ_ONLY_OPERATION_EXTENSION], json!(true));
    }

    /// A write operation answers with its declared `successStatus`, not a
    /// uniform 200: a records-create style write answers 201.
    #[test]
    fn a_write_answers_its_declared_success_status() {
        let mut value = profile_value();
        let write = value["operations"]
            .as_array_mut()
            .expect("the operations are a list")
            .iter_mut()
            .find(|operation| operation["id"] == "cases-find")
            .expect("the profile declares the write");
        write["successStatus"] = json!(201);
        let declared: AdapterProfile = serde_json::from_value(value).expect("the profile decodes");
        let document = assemble(&declared, &project(both_bindings())).expect("the assembly runs");
        let find = &document["paths"]["/v2/cases/case"]["post"];
        assert!(
            find["responses"].get("201").is_some(),
            "the declared success status answers: {}",
            find["responses"]
        );
        assert!(
            find["responses"].get("200").is_none(),
            "no uniform 200 shadows the declared status: {}",
            find["responses"]
        );
    }

    fn async_profile() -> AdapterProfile {
        let mut value = profile_value();
        let write = &mut value["operations"][1];
        write["successStatus"] = json!(202);
        write
            .as_object_mut()
            .expect("write operation")
            .remove("pagination");
        write["asyncCompletion"] = json!({
            "completedStatus": 200,
            "statusPath": "/v2/write-status/{statusId}",
            "acceptedEnvelope": r#"{"state":"accepted","link":"{{statusLink}}","expiresAt":"{{statusExpiresAt}}","requestId":"{{requestId}}"}"#,
        });
        serde_json::from_value(value).expect("the async profile decodes")
    }

    /// Exercise the same read, write and status GET with each profile's
    /// actual error classes, default statuses and problem envelope.
    fn async_document_with_problems_from(bytes: &[u8]) -> Value {
        use registry_platform_yaml::{Expect, Reader};

        let declared = Reader::new("profile.yaml")
            .decode::<AdapterProfile>(bytes, &Expect::one(&crate::check::PROFILE_FORMAT))
            .expect("the profile decodes")
            .value;
        let mut profile = async_profile();
        profile.problems = declared.problems;
        profile.problem_envelope = declared.problem_envelope;
        assemble(&profile, &project(both_bindings())).expect("the contract assembles")
    }

    fn assert_call_context_responses(operation: &Value) {
        for status in ["400", "403"] {
            assert_eq!(
                operation["responses"][status]["content"]["application/problem+json"]["schema"],
                json!({"$ref": "#/components/schemas/Problem"}),
                "{} must declare the profile problem at {status}",
                operation["operationId"]
            );
        }
    }

    const RECORDS_PROFILE: &[u8] =
        include_bytes!("../../../../products/adapter/profiles/breg-records/profile.yaml");
    const MINIMAL_PROFILE: &[u8] = include_bytes!("../../tests/fixtures/minimal/profile.yaml");

    #[test]
    fn call_context_refusals_on_effective_contract_get_use_the_profile_problem() {
        let document = async_document_with_problems_from(RECORDS_PROFILE);
        let path = registry_adapter::engine::effective_contract::WELL_KNOWN_PATH;
        assert_call_context_responses(&document["paths"][path]["get"]);
    }

    #[test]
    fn call_context_refusals_on_bound_operations_override_the_facade_default_status() {
        // The records profile maps both to source.facade (400).
        // The minimal profile maps both to cases.boundary (500).
        for bytes in [RECORDS_PROFILE, MINIMAL_PROFILE] {
            let document = async_document_with_problems_from(bytes);
            assert_call_context_responses(&document["paths"]["/v2/cases/case/{case_id}"]["get"]);
            assert_call_context_responses(&document["paths"]["/v2/cases/case"]["post"]);
        }
    }

    #[test]
    fn call_context_refusals_on_async_status_get_override_the_facade_default_status() {
        let document = async_document_with_problems_from(MINIMAL_PROFILE);
        assert_call_context_responses(&document["paths"]["/v2/write-status/{statusId}"]["get"]);
    }

    #[test]
    fn call_context_refusals_share_an_existing_status_without_replacing_its_description() {
        let document = async_document_with_problems_from(include_bytes!(
            "../../../../products/adapter/profiles/case-api/profile.yaml"
        ));
        let read = &document["paths"]["/v2/cases/case/{case_id}"]["get"];
        assert_call_context_responses(read);
        assert_eq!(
            read["responses"]["403"]["description"],
            "the case service refused the request"
        );
    }

    #[test]
    fn call_context_refusals_keep_the_records_problem_closed_in_production() {
        let document = async_document_with_problems_from(RECORDS_PROFILE);
        let schema = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&document["components"]["schemas"]["Problem"])
            .expect("the problem schema compiles");
        for status in [400, 403] {
            let mut problem = json!({
                "code": "source.facade",
                "title": "the facade request was not valid",
                "status": status,
            });
            assert!(schema.is_valid(&problem));
            problem["failedCheck"] = json!("operation");
            assert!(!schema.is_valid(&problem));
        }
    }

    #[test]
    fn async_write_declares_distinct_accepted_and_terminal_responses_and_status_get() {
        let document = assemble(&async_profile(), &project(both_bindings()))
            .expect("the asynchronous contract assembles");
        let write = &document["paths"]["/v2/cases/case"]["post"];
        let accepted = &write["responses"]["202"]["content"]["application/json"]["schema"];
        assert_eq!(accepted["properties"]["state"]["const"], "accepted");
        assert_eq!(accepted["properties"]["link"]["type"], "string");
        assert_eq!(accepted["properties"]["expiresAt"]["type"], "string");
        assert_eq!(accepted["properties"]["requestId"]["type"], "string");
        assert_eq!(accepted["additionalProperties"], false);
        assert!(accepted["properties"].get("cases").is_none());
        assert!(
            write["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
                .get("cases")
                .is_some()
        );
        let status = &document["paths"]["/v2/write-status/{statusId}"]["get"];
        assert_eq!(status["security"], json!([{"bearerAuth": []}]));
        let parameters = status["parameters"].as_array().expect("status parameters");
        assert_eq!(parameters.iter().filter(|p| p["in"] == "path").count(), 1);
        assert!(parameters.iter().all(|p| p["in"] != "query"));
        let handle = parameters
            .iter()
            .find(|p| p["name"] == "statusId")
            .expect("the opaque status handle is the only path input");
        assert_eq!(handle["required"], true);
        assert_eq!(
            handle["schema"],
            json!({"type":"string","pattern":REQUEST_ID_PATTERN})
        );
        assert_eq!(status["responses"]["202"], write["responses"]["202"]);
        assert_eq!(status["responses"]["200"], write["responses"]["200"]);
        assert!(status.get("requestBody").is_none());
        assert!(status["responses"].get("404").is_some());
        assert!(status["responses"].get("412").is_some());
    }

    /// The bodiless status GET does not advertise the write's request-body
    /// problems (413, 415); the problems a stored terminal failure can
    /// replay stay declared.
    #[test]
    fn async_status_get_omits_the_write_request_body_problems() {
        let mut value = serde_json::to_value(async_profile()).expect("profile JSON");
        let problems = value["problems"].as_array_mut().expect("problems");
        problems.push(json!({
            "code": "cases.too-large", "status": 413,
            "title": "The request body is too large.", "classes": ["facade.payload-too-large"],
        }));
        problems.push(json!({
            "code": "cases.media-type", "status": 415,
            "title": "The request body type is not JSON.",
            "classes": ["facade.unsupported-media-type"],
        }));
        let profile: AdapterProfile = serde_json::from_value(value).expect("profile decodes");
        let document =
            assemble(&profile, &project(both_bindings())).expect("the contract assembles");
        let write = &document["paths"]["/v2/cases/case"]["post"]["responses"];
        let status = &document["paths"]["/v2/write-status/{statusId}"]["get"]["responses"];
        for code in ["413", "415"] {
            assert!(write.get(code).is_some(), "the write keeps {code}");
            assert!(
                status.get(code).is_none(),
                "the status GET omits {code}: {status}"
            );
        }
        assert_eq!(
            status["409"], write["409"],
            "a replayable terminal failure stays"
        );
    }

    #[test]
    fn async_status_path_is_shared_across_record_bindings_with_exact_terminal_schema_union() {
        let mut value = serde_json::to_value(project(both_bindings())).expect("project JSON");
        let mut second = value["recordTypes"][0].clone();
        second["name"] = json!("appeal");
        second["fields"] = json!([{"name":"reason","type":"string","required":true}]);
        value["recordTypes"]
            .as_array_mut()
            .expect("record types")
            .push(second);
        value["bindings"]
            .as_array_mut()
            .expect("bindings")
            .push(json!({
                "id":"appeal-find", "operation":"cases-find", "recordType":"appeal",
                "route":"case-find", "maximumUpstreamCalls":11,
            }));
        let project: AdapterProject = serde_json::from_value(value).expect("project decodes");
        let document = assemble(&async_profile(), &project).expect("shared status GET assembles");
        let status = &document["paths"]["/v2/write-status/{statusId}"]["get"];
        let variants = status["responses"]["200"]["content"]["application/json"]["schema"]["anyOf"]
            .as_array()
            .expect("both bound record schemas are declared");
        assert_eq!(variants.len(), 2);
        for path in ["/v2/cases/case", "/v2/cases/appeal"] {
            let expected = &document["paths"][path]["post"]["responses"]["200"]["content"]
                ["application/json"]["schema"];
            assert!(
                variants.contains(expected),
                "each original terminal schema is preserved"
            );
        }
        assert_eq!(
            document["paths"]["/v2/write-status/{statusId}"]
                .as_object()
                .expect("one status path")
                .len(),
            1
        );
    }

    /// A search binding's declared filters appear as typed equality query
    /// parameters, sorted by name beside the profile's pagination
    /// parameters.
    #[test]
    fn filters_become_typed_equality_query_parameters() {
        let document = assemble(
            &profile(),
            &project(json!([{
                "id": "case-find",
                "operation": "cases-find",
                "recordType": "case",
                "route": "case-find",
                "filters": ["opened_on", "case_type"],
                "maximumUpstreamCalls": 11,
            }])),
        )
        .expect("the assembly runs");
        let parameters = &document["paths"]["/v2/cases/case"]["post"]["parameters"];
        assert_eq!(
            parameters,
            &json!([
                {
                    "name": "case_type",
                    "in": "query",
                    "required": true,
                    "schema": {"type": "string"},
                },
                {
                    "name": "maxResults",
                    "in": "query",
                    "required": false,
                    "schema": {"type": "integer", "minimum": 10, "maximum": 500},
                },
                {
                    "name": "opened_on",
                    "in": "query",
                    "required": true,
                    "schema": {"type": "string", "format": "date"},
                },
                {
                    "name": "pageStateToken",
                    "in": "query",
                    "required": false,
                    "schema": {"type": "string"},
                },
                idempotency_key_parameter(),
                contract_pin_parameter(),
            ]),
            "the binding's filters join the pagination parameters in name order"
        );
    }

    /// Every binding of one operation resolves through its own record type:
    /// the same operation bound to two record types compiles two concrete
    /// operations, each envelope schema carrying its own record type's
    /// fields.
    #[test]
    fn every_binding_of_an_operation_resolves_through_its_own_record_type() {
        let two_types = serde_json::from_value(json!({
            "project": {"id": "case-deployment", "version": "1"},
            "profile": {"id": "case-api", "version": "1", "digest": PINNED_DIGEST},
            "pack": {"id": "case-api-pack", "version": "1", "digest": PINNED_DIGEST},
            "recordTypes": [
                {
                    "name": "case",
                    "fields": [{"name": "case_type", "type": "string", "required": true}],
                },
                {
                    "name": "incident",
                    "fields": [{"name": "incident_kind", "type": "string", "required": true}],
                },
            ],
            "templatedRoutes": [],
            "bindings": [
                {
                    "id": "case-get",
                    "operation": "cases-get",
                    "recordType": "case",
                    "route": "case-find",
                    "maximumUpstreamCalls": 4,
                },
                {
                    "id": "incident-get",
                    "operation": "cases-get",
                    "recordType": "incident",
                    "route": "case-find",
                    "maximumUpstreamCalls": 4,
                },
            ],
            "accessProfiles": [],
        }))
        .expect("the project decodes");
        let document = assemble(&profile(), &two_types).expect("the assembly runs");
        let case = &document["paths"]["/v2/cases/case/{case_id}"]["get"]["responses"]["200"]
            ["content"]["application/json"]["schema"]["properties"]["case"]["properties"];
        assert_eq!(case["case_type"], json!({"type": "string"}));
        assert!(case.get("incident_kind").is_none());
        let incident = &document["paths"]["/v2/cases/incident/{case_id}"]["get"]["responses"]
            ["200"]["content"]["application/json"]["schema"]["properties"]["case"]["properties"];
        assert_eq!(incident["incident_kind"], json!({"type": "string"}));
        assert!(incident.get("case_type").is_none());
    }

    /// A parameterized part member keeps its string type and loses the
    /// stand-in const; a literal that names no part keeps its const.
    #[test]
    fn parameterized_parts_lose_their_const() {
        let document = assemble(&profile(), &project(both_bindings())).expect("the assembly runs");
        let meta = &document["paths"]["/v2/cases/case/{case_id}"]["get"]["responses"]["200"]
            ["content"]["application/json"]["schema"]["properties"]["meta"]["properties"];
        assert_eq!(meta["registryIdentifier"], json!({"type": "string"}));

        let with_literal = serde_json::from_value(json!({
            "id": "case-api",
            "version": "1",
            "operations": [{
                "id": "cases-get",
                "method": "GET",
                "path": "/v2/cases/{type}",
                "pathParameters": ["type"],
                "recordTypeParameter": "type",
                "responseEnvelope": r#"{"kind": "case", "meta": {"registryIdentifier": "registryIdentifier"}}"#,
            }],
            "problems": [
                {
                    "code": "cases.missing",
                    "status": 404,
                    "title": "No case answers the request.",
                    "classes": ["outcome.not-found"],
                },
            ],
            "problemEnvelope": PROBLEM_ENVELOPE,
            "parameterizedParts": [
                {"name": "registryIdentifier", "description": "the registry"},
            ],
        }))
        .expect("the profile decodes");
        let document = assemble(
            &with_literal,
            &project(json!([{
                "id": "case-get",
                "operation": "cases-get",
                "recordType": "case",
                "route": "case-find",
                "maximumUpstreamCalls": 4,
            }])),
        )
        .expect("the assembly runs");
        let properties = &document["paths"]["/v2/cases/case"]["get"]["responses"]["200"]["content"]
            ["application/json"]["schema"]["properties"];
        assert_eq!(
            properties["kind"],
            json!({"type": "string", "const": "case"})
        );
        assert_eq!(
            properties["meta"]["properties"]["registryIdentifier"],
            json!({"type": "string"})
        );
    }

    /// An operation no binding binds emits no authored path. A project with
    /// no bindings still carries exactly the protected system contract route.
    #[test]
    fn an_unbound_operation_emits_no_path() {
        let document = assemble(&profile(), &project(json!([]))).expect("the assembly runs");
        let paths = document["paths"].as_object().expect("paths object");
        assert_eq!(
            paths.keys().map(String::as_str).collect::<Vec<_>>(),
            [registry_adapter::engine::effective_contract::WELL_KNOWN_PATH]
        );
        assert!(paths.get("/v2/cases/case/{case_id}").is_none());
        assert!(paths.get("/v2/cases/case").is_none());
        assert_eq!(
            paths[registry_adapter::engine::effective_contract::WELL_KNOWN_PATH]["get"]
                ["operationId"],
            "adapter-effective-contract"
        );
        let responses = &paths[registry_adapter::engine::effective_contract::WELL_KNOWN_PATH]
            ["get"]["responses"];
        assert!(
            responses.get("403").is_some(),
            "effective-contract must document 403 admission refusals"
        );
        assert_eq!(
            responses["403"]["content"]["application/problem+json"]["schema"]["$ref"],
            "#/components/schemas/Problem"
        );
    }

    /// The compiled path is the one the listener serves, whether the
    /// record-type placeholder fills a segment or sits inside one.
    #[test]
    fn the_concrete_path_follows_the_shared_substitution_rule() {
        assert_eq!(
            concrete_path("/v1/{type}/{id}", Some("type"), "case"),
            "/v1/case/{id}"
        );
        assert_eq!(
            concrete_path("/v1/{type}.json", Some("type"), "case"),
            "/v1/case.json"
        );
        assert_eq!(concrete_path("/v1/{type}", None, "case"), "/v1/{type}");
    }

    /// Two bindings whose concrete paths collide refuse the assembly with
    /// the collision finding.
    #[test]
    fn colliding_concrete_paths_refuse() {
        let findings = assemble(
            &profile(),
            &project(json!([
                {
                    "id": "case-get",
                    "operation": "cases-get",
                    "recordType": "case",
                    "route": "case-find",
                    "maximumUpstreamCalls": 4,
                },
                {
                    "id": "case-get-again",
                    "operation": "cases-get",
                    "recordType": "case",
                    "route": "case-find",
                    "maximumUpstreamCalls": 4,
                },
            ])),
        )
        .expect_err("the collision refuses");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "adapterctl.compile.path-collision");
    }

    /// A binding whose concrete path is the health or ready route refuses the
    /// assembly, because the listener answers those routes itself.
    #[test]
    fn a_concrete_path_equal_to_the_health_or_ready_route_refuses() {
        let mut declared = profile_value();
        declared["operations"][1]["path"] = json!("/{type}");
        let profile: AdapterProfile =
            serde_json::from_value(declared).expect("the profile decodes");
        for (record_type, route) in [("health", "health"), ("ready", "ready")] {
            let findings = assemble(
                &profile,
                &project_of_record_type(
                    record_type,
                    json!([{
                        "id": "case-find",
                        "operation": "cases-find",
                        "recordType": record_type,
                        "route": "case-find",
                        "maximumUpstreamCalls": 11,
                    }]),
                ),
            )
            .expect_err("the reserved path refuses");
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert_eq!(findings[0].code, "adapterctl.compile.reserved-path");
            assert!(findings[0].message.contains(route), "{findings:?}");
        }
        assemble(
            &profile,
            &project_of_record_type(
                "cases",
                json!([{
                    "id": "case-find",
                    "operation": "cases-find",
                    "recordType": "cases",
                    "route": "case-find",
                    "maximumUpstreamCalls": 11,
                }]),
            ),
        )
        .expect("an ordinary record type compiles");
    }

    /// The same authored bytes compile to the same rendered bytes.
    #[test]
    fn the_document_is_deterministic() {
        let first = render(&assemble(&profile(), &project(both_bindings())).expect("assembles"));
        let second = render(&assemble(&profile(), &project(both_bindings())).expect("assembles"));
        assert_eq!(first, second);
        assert!(first.ends_with("}\n"));
    }

    /// The sorted walk changes no member: the rendered bytes parse back to
    /// exactly the document. Under the default map implementation the
    /// members already iterate sorted, so the walk is unobservable here; a
    /// `preserve_order` build renders these same bytes through it.
    #[test]
    fn the_rendered_bytes_round_trip_the_document() {
        let document = assemble(&profile(), &project(both_bindings())).expect("assembles");
        let text = render(&document);
        let parsed: Value = serde_json::from_str(&text).expect("the rendered bytes parse");
        assert_eq!(parsed, document);
    }

    /// The filter assembler offers one required typed equality parameter
    /// per declared field, in the record type's declared order.
    #[test]
    fn filter_parameters_are_typed_equality_parameters() {
        let record_type: RecordType = serde_json::from_value(json!({
            "name": "case",
            "fields": [
                {"name": "case_type", "type": "string", "required": true},
                {"name": "severity", "type": "integer"},
                {"name": "opened_on", "type": "date"},
            ],
        }))
        .expect("the record type decodes");
        assert_eq!(
            filter_parameters(&record_type.fields.iter().collect::<Vec<_>>()),
            vec![
                json!({
                    "name": "case_type",
                    "in": "query",
                    "required": true,
                    "schema": {"type": "string"},
                }),
                json!({
                    "name": "severity",
                    "in": "query",
                    "required": true,
                    "schema": {"type": "integer"},
                }),
                json!({
                    "name": "opened_on",
                    "in": "query",
                    "required": true,
                    "schema": {"type": "string", "format": "date"},
                }),
            ]
        );
    }

    /// The problem assembler answers one response per distinct status, each
    /// referencing the shared problem schema; the first problem carrying a
    /// status describes its response.
    #[test]
    fn problem_responses_are_keyed_by_status() {
        let responses = problem_responses(&profile());
        assert_eq!(responses.len(), 2);
        assert_eq!(
            responses["404"]["description"],
            "No case answers the request."
        );
        assert_eq!(
            responses["409"]["content"]["application/problem+json"]["schema"],
            json!({"$ref": "#/components/schemas/Problem"})
        );
    }

    /// Every compiled operation answers the profile's problems beside its
    /// success response and the contract protocol's fixed 412 and 503. The
    /// optional whole-contract pin is declared on every authored operation,
    /// and writes declare the required Idempotency-Key header.
    #[test]
    fn error_responses_follow_the_problems_list() {
        let document = assemble(&profile(), &project(both_bindings())).expect("the assembly runs");
        for (path, method) in [
            ("/v2/cases/case/{case_id}", "get"),
            ("/v2/cases/case", "post"),
        ] {
            let responses = &document["paths"][path][method]["responses"];
            let keys: Vec<&str> = responses
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(keys, ["200", "404", "409", "412", "503"], "{path} {method}");
            assert_eq!(
                responses["404"],
                json!({
                    "description": "No case answers the request.",
                    "content": {
                        "application/problem+json": {
                            "schema": {"$ref": "#/components/schemas/Problem"}
                        }
                    },
                })
            );
            assert_eq!(
                responses["412"]["content"]["application/problem+json"]["schema"]["$ref"],
                "#/components/schemas/ContractPreconditionProblem"
            );
            assert_eq!(
                responses["503"]["content"]["application/problem+json"]["schema"]["$ref"],
                "#/components/schemas/ContractUnavailableProblem"
            );
            let parameters = document["paths"][path][method]["parameters"]
                .as_array()
                .expect("parameters");
            let pin = parameters
                .iter()
                .find(|parameter| {
                    parameter["name"] == registry_adapter::engine::effective_contract::PIN_HEADER
                })
                .expect("whole-contract pin header");
            assert_eq!(pin, &contract_pin_parameter());
            let key = parameters
                .iter()
                .find(|parameter| parameter["name"] == "Idempotency-Key");
            if method == "get" {
                assert!(key.is_none(), "read operations declare no Idempotency-Key");
            } else {
                assert_eq!(key, Some(&idempotency_key_parameter()));
            }
        }
    }

    /// A profile problem at the same status as a protocol problem (such as
    /// 503) stays in the contract alongside the protocol schema under anyOf.
    #[test]
    fn protocol_problem_merges_with_a_profile_problem_at_the_same_status() {
        let mut declared = profile_value();
        declared["problems"]
            .as_array_mut()
            .expect("problems list")
            .push(json!({
                "code": "cases.breaker",
                "status": 503,
                "title": "The circuit protecting the source is open.",
                "classes": ["breaker.open"],
            }));
        let profile: AdapterProfile =
            serde_json::from_value(declared).expect("the profile decodes");
        let document = assemble(&profile, &project(both_bindings())).expect("the assembly runs");
        let response = &document["paths"]["/v2/cases/case/{case_id}"]["get"]["responses"]["503"];
        assert_eq!(
            response["content"]["application/problem+json"]["schema"],
            json!({
                "anyOf": [
                    {"$ref": "#/components/schemas/Problem"},
                    {"$ref": "#/components/schemas/ContractUnavailableProblem"},
                ]
            })
        );
        assert!(response["content"].get("application/json").is_none());
    }

    #[test]
    fn consultation_contract_embeds_public_schemas_and_every_ref_resolves_locally() {
        let project: AdapterProject = serde_json::from_value(json!({
            "project": {"id": "consultation", "version": "1"},
            "consultation": {
                "contract": "https://registry.example/contracts/1/openapi.yaml",
                "collections": [{
                    "recordType": "people",
                    "registry": "urn:registry:people",
                    "view": "public",
                    "dataSchema": "person"
                }]
            },
            "pack": {
                "id": "source", "version": "1",
                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            },
            "recordTypes": [{"name": "people", "fields": []}],
            "bindings": [{
                "id": "people-retrieve", "operation": "retrieve",
                "recordType": "people", "route": "source-read",
                "maximumUpstreamCalls": 1
            }],
            "accessProfiles": [{
                "id": "reader", "scopes": ["records.read"],
                "operations": ["retrieve"], "recordTypes": ["people"]
            }]
        }))
        .expect("Consultation project");
        let checked = registry_adapter::engine::public_schema::check_public_schema(json!({
            "$id": "https://registry.example/schemas/person/1/schema.json",
            "type": "object",
            "additionalProperties": false,
            "required": ["name"],
            "properties": {"name": {"$ref": "#/$defs/name"}},
            "$defs": {"name": {"type": "string", "minLength": 1}}
        }))
        .expect("checked public schema");
        let schemas = BTreeMap::from([(
            "person".to_owned(),
            ConsultationSchema {
                identity: checked.identity().to_owned(),
                component: checked.for_component("person"),
            },
        )]);
        let document = assemble_consultation(&project, &schemas).expect("assembled contract");
        assert_eq!(
            document["paths"]["/v1/collections/people/records/{recordId}"]["get"]["responses"]
                ["200"]["content"]["application/json"]["schema"]["properties"]["data"]["$ref"],
            "#/components/schemas/person"
        );
        assert_eq!(
            document["components"]["schemas"]["person"]["x-public-schema-id"],
            "https://registry.example/schemas/person/1/schema.json"
        );
        assert_eq!(
            document["components"]["schemas"]["person"]["properties"]["name"]["$ref"],
            "#/components/schemas/person/$defs/name"
        );
        assert_local_references_resolve(&document, &document);
    }

    fn assert_local_references_resolve(document: &Value, value: &Value) {
        match value {
            Value::Array(items) => {
                for item in items {
                    assert_local_references_resolve(document, item);
                }
            }
            Value::Object(object) => {
                if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
                    assert!(
                        reference.starts_with("#/"),
                        "external reference: {reference}"
                    );
                    assert!(
                        document.pointer(&reference[1..]).is_some(),
                        "unresolved reference: {reference}"
                    );
                }
                for member in object.values() {
                    assert_local_references_resolve(document, member);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
}
