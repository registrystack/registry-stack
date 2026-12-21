// SPDX-License-Identifier: Apache-2.0
use axum::{
    body::Bytes,
    extract::State,
    http::{header::HeaderValue, HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use registry_mcp::adapter::{
    contract_digest, AdapterContract, AdapterProvider, AdapterToolBinding, CONTRACT_PATH,
};
use registry_mcp_edge::{
    AuthorizationFactory, FixedAuthorizationFactory, Invocation, Provider, ProviderOutcome,
    VerifiedCaller,
};
use registry_platform_httpsec::TraceContext;
use registry_platform_httputil::client::StaticToken;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use url::Url;

const SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";
const MACHINE_TOKEN: &str = "adapter-machine-token";

fn document(success_status: u16) -> Value {
    let empty = json!({"type":"object","additionalProperties":false,"properties":{}});
    let protocol_problem = |code: &str, status: u16, title: &str| {
        json!({
            "type":"object",
            "properties":{
                "code":{"const":code},
                "status":{"const":status},
                "title":{"const":title},
                "requestId":{"type":"string","minLength":32,"maxLength":32,"pattern":"^[0-9a-f]{32}$"}
            },
            "required":["code","status","title","requestId"],
            "additionalProperties":false
        })
    };
    let contract = json!({
        "schemaDialect":SCHEMA_DIALECT,
        "project":{"id":"fixture","version":"1"},
        "profileVersion":"1",
        "artifactDeploymentDigest":format!("sha256:{}", "a".repeat(64)),
        "authentication":{"scheme":"bearer","audience":"https://adapter.example.invalid/","clientAdmission":"allowlist"},
        "authority":{
            "callerMode":"trusted-machine",
            "representedSubject":"unsupported",
            "personalDelegation":"unsupported",
            "targetBinding":"unsupported",
            "rowDisclosureAuthority":"not-granted",
            "fieldDisclosureAuthority":"not-granted"
        },
        "operations":[{
            "id":"records.list","version":"1","bindingId":"read","profileOperationId":"list",
            "method":"GET","path":"/records","support":"served","effect":"read",
            "successStatus":success_status,
            "input":{"path":empty.clone(),"query":empty.clone()},"output":empty,
            "access":{"anyOf":[{"allScopes":["read"]}]}
        }],
        "unserved":[],
        "problemSchema":{
            "type":"object",
            "additionalProperties":false,
            "properties":{
                "code":{"type":"string"},
                "detail":{"type":"string"},
                "status":{"type":"integer"},
                "title":{"type":"string"}
            },
            "required":["code","status","title"]
        },
        "protocolProblems":{
            "schema":{"$schema":SCHEMA_DIALECT,"oneOf":[
                protocol_problem("adapter.contract.precondition-failed",412,"Effective contract precondition failed"),
                protocol_problem("adapter.contract.unavailable",503,"Effective contract unavailable")
            ]},
            "problems":[
                {"code":"adapter.contract.precondition-failed","status":412,"title":"Effective contract precondition failed"},
                {"code":"adapter.contract.unavailable","status":503,"title":"Effective contract unavailable"}
            ]
        }
    });
    json!({
        "apiVersion":"id.registrystack.org/formats/adapter/effective-contract/v1alpha1",
        "kind":"AdapterEffectiveContract",
        "digest":contract_digest(&contract).unwrap(),
        "contract":contract
    })
}

#[derive(Clone)]
struct AdapterState {
    runtime_contract: Value,
    contract_headers: Arc<Mutex<Vec<HeaderMap>>>,
    operation_status: StatusCode,
    operation_body: Value,
    request_id: Option<String>,
    response_posture: Option<&'static str>,
    operation_requests: Arc<Mutex<Vec<OperationRequest>>>,
}

#[derive(Clone)]
struct OperationRequest {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
}

async fn runtime_contract(State(state): State<AdapterState>, headers: HeaderMap) -> Json<Value> {
    state.contract_headers.lock().unwrap().push(headers);
    let mut document = state.runtime_contract;
    document["readiness"] = json!({"ready":true,"configuration":"ready","audit":"ready"});
    Json(document)
}

async fn operation(
    State(state): State<AdapterState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state
        .operation_requests
        .lock()
        .unwrap()
        .push(OperationRequest {
            method,
            uri,
            headers,
            body,
        });
    let status = state.operation_status;
    let mut response = (status, Json(state.operation_body)).into_response();
    if !status.is_success() {
        response.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/problem+json"),
        );
    }
    if let Some(posture) = state.response_posture {
        response
            .headers_mut()
            .insert("registry-posture", HeaderValue::from_static(posture));
    }
    if let Some(request_id) = state.request_id {
        response.headers_mut().insert(
            "x-registry-request-id",
            HeaderValue::from_str(&request_id).unwrap(),
        );
    }
    response
}

async fn invoke(
    success_status: u16,
    actual_status: StatusCode,
    operation_body: Value,
    request_id: Option<&str>,
) -> (ProviderOutcome, Vec<OperationRequest>, usize, String) {
    invoke_with_options(
        success_status,
        actual_status,
        operation_body,
        request_id,
        4096,
        Map::from_iter([
            ("path".to_owned(), json!({})),
            ("query".to_owned(), json!({})),
        ]),
    )
    .await
}

async fn invoke_with_options(
    success_status: u16,
    actual_status: StatusCode,
    operation_body: Value,
    request_id: Option<&str>,
    maximum_response_bytes: u64,
    arguments: Map<String, Value>,
) -> (ProviderOutcome, Vec<OperationRequest>, usize, String) {
    invoke_document(
        document(success_status),
        actual_status,
        operation_body,
        request_id,
        maximum_response_bytes,
        arguments,
    )
    .await
}

async fn invoke_document(
    document: Value,
    actual_status: StatusCode,
    operation_body: Value,
    request_id: Option<&str>,
    maximum_response_bytes: u64,
    arguments: Map<String, Value>,
) -> (ProviderOutcome, Vec<OperationRequest>, usize, String) {
    let digest = document["digest"].as_str().unwrap().to_owned();
    let contract =
        AdapterContract::parse(&serde_json::to_vec(&document).unwrap(), &digest).unwrap();
    let operation_requests = Arc::new(Mutex::new(Vec::new()));
    let contract_headers = Arc::new(Mutex::new(Vec::new()));
    let state = AdapterState {
        runtime_contract: document,
        contract_headers: Arc::clone(&contract_headers),
        operation_status: actual_status,
        operation_body,
        request_id: request_id.map(str::to_owned),
        response_posture: None,
        operation_requests: Arc::clone(&operation_requests),
    };
    let app = Router::new()
        .route(&format!("/adapter/{CONTRACT_PATH}"), get(runtime_contract))
        .route("/adapter/records", get(operation).post(operation))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut bindings = std::collections::BTreeMap::new();
    bindings.insert(
        "read_records".to_owned(),
        AdapterToolBinding {
            operation: "records.list".to_owned(),
            description: "List configured records.".to_owned(),
        },
    );
    let provider = AdapterProvider::new(
        Url::parse(&format!("http://{address}/adapter")).unwrap(),
        contract,
        bindings,
        "https://adapter.example.invalid/",
        maximum_response_bytes,
    )
    .unwrap();
    let caller = VerifiedCaller::for_test(
        "https://issuer.example.invalid/",
        "machine",
        "gateway",
        "inbound-token",
        i64::MAX,
        "principal",
        "client",
    );
    let factory =
        FixedAuthorizationFactory::new(Arc::new(StaticToken::new(MACHINE_TOKEN).unwrap()));
    let authorization = factory.authorization(&caller).unwrap();
    const LIST_PARENT: &str = "00-11111111111111111111111111111111-1234567890abcdef-01";
    const CALL_PARENT: &str = "00-22222222222222222222222222222222-fedcba0987654321-00";
    let list_trace = trace_context(LIST_PARENT);
    let tools = provider
        .list_tools(&caller, authorization.clone(), Some(&list_trace))
        .await
        .expect("the configured adapter catalog is available");
    let description = tools[0]
        .description
        .as_deref()
        .expect("configured tool description")
        .to_owned();
    {
        let requests = contract_headers.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_machine_request(&requests[0], address, LIST_PARENT);
        assert!(!requests[0].contains_key("x-registry-adapter-contract"));
    }
    let tool = provider.resolve_tool("read_records").unwrap();
    let call_trace = trace_context(CALL_PARENT);
    let outcome = provider
        .invoke(
            &caller,
            authorization,
            Invocation {
                request_id: uuid::Uuid::new_v4(),
                tool: &tool,
                arguments: Some(&arguments),
                trace: Some(&call_trace),
            },
        )
        .await;
    task.abort();
    let requests = operation_requests.lock().unwrap().clone();
    for request in &requests {
        assert_machine_request(&request.headers, address, CALL_PARENT);
        assert_eq!(
            request.headers["x-registry-adapter-contract"],
            digest.as_str()
        );
    }
    let contract_fetches_during_invocation = contract_headers.lock().unwrap().len() - 1;
    (
        outcome,
        requests,
        contract_fetches_during_invocation,
        description,
    )
}

fn trace_context(parent: &'static str) -> TraceContext {
    let mut headers = HeaderMap::new();
    headers.insert("traceparent", HeaderValue::from_static(parent));
    headers.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
    TraceContext::from_inbound(&headers).expect("valid traceparent")
}

fn assert_machine_request(headers: &HeaderMap, address: std::net::SocketAddr, parent: &str) {
    assert!(headers.get_all("traceparent").iter().eq([parent]));
    assert!(!headers.contains_key("tracestate"));
    assert_eq!(headers["host"].to_str().unwrap(), address.to_string());
    assert_eq!(headers["accept"], "application/json");
    let bearer = format!("Bearer {MACHINE_TOKEN}");
    assert!(
        headers
            .get("authorization")
            .is_some_and(|value| value == bearer.as_str()),
        "the selected Adapter request must carry the fixture machine bearer"
    );
}

#[tokio::test]
async fn provider_sends_only_the_contract_pin_and_accepts_the_declared_success_status() {
    let (outcome, requests, contract_fetches, description) = invoke(
        201,
        StatusCode::CREATED,
        json!({}),
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    let ProviderOutcome::Success { value, .. } = outcome else {
        panic!("declared adapter success was refused");
    };
    assert_eq!(
        value["traceId"], "0123456789abcdef0123456789abcdef",
        "the public trace id preserves the Adapter's raw request id"
    );
    assert_eq!(requests.len(), 1);
    assert_eq!(
        contract_fetches, 0,
        "invocation relies on the Adapter's atomic contract pin, not a preflight fetch"
    );
    assert_eq!(description, "List configured records.");
    assert_eq!(requests[0].method, Method::GET);
    assert_eq!(requests[0].uri.path(), "/adapter/records");
    assert!(requests[0].body.is_empty());
    assert!(!requests[0]
        .headers
        .contains_key("x-registry-correlation-id"));
}

#[tokio::test]
async fn provider_sends_read_post_json_and_query_under_the_contract_origin() {
    let mut document = document(200);
    let operation = &mut document["contract"]["operations"][0];
    operation["method"] = json!("POST");
    operation["input"]["query"] = json!({
        "type":"object","additionalProperties":false,
        "properties":{"region":{"type":"string"}},"required":["region"]
    });
    operation["input"]["body"] = json!({
        "type":"object","additionalProperties":false,
        "properties":{"active":{"type":"boolean"}},"required":["active"]
    });
    document["digest"] = json!(contract_digest(&document["contract"]).unwrap());
    let body = json!({"active":true});
    let (outcome, requests, contract_fetches, _) = invoke_document(
        document,
        StatusCode::OK,
        json!({}),
        Some("0123456789abcdef0123456789abcdef"),
        4096,
        Map::from_iter([
            ("query".to_owned(), json!({"region":"north & south"})),
            ("body".to_owned(), body.clone()),
        ]),
    )
    .await;
    assert!(matches!(outcome, ProviderOutcome::Success { .. }));
    assert_eq!(contract_fetches, 0);
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, Method::POST);
    assert_eq!(request.uri.path(), "/adapter/records");
    assert_eq!(request.uri.query(), Some("region=north+%26+south"));
    assert_eq!(request.headers["content-type"], "application/json");
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        body
    );
}

#[tokio::test]
async fn provider_rejects_a_schema_valid_body_at_the_wrong_http_status() {
    let (outcome, requests, _, _) = invoke(
        204,
        StatusCode::OK,
        json!({}),
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    let ProviderOutcome::Failure(failure) = outcome else {
        panic!("wrong status was accepted");
    };
    assert_eq!(failure.code(), "adapter-protocol-invalid");
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn provider_requires_the_exact_adapter_request_id_header_shape() {
    for request_id in [
        None,
        Some("01234567-89ab-cdef-0123-456789abcdef"),
        Some("0123456789ABCDEF0123456789ABCDEF"),
    ] {
        let (outcome, requests, _, _) = invoke(200, StatusCode::OK, json!({}), request_id).await;
        let ProviderOutcome::Failure(failure) = outcome else {
            panic!("invalid request identity was accepted");
        };
        assert_eq!(failure.code(), "adapter-protocol-invalid");
        assert_eq!(requests.len(), 1);
    }
}

#[tokio::test]
async fn ordinary_profile_503_is_not_misclassified_as_a_protocol_problem() {
    let (outcome, requests, _, _) = invoke(
        200,
        StatusCode::SERVICE_UNAVAILABLE,
        json!({
            "code":"source.breaker",
            "status":503,
            "title":"Source temporarily unavailable"
        }),
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    let ProviderOutcome::Failure(failure) = outcome else {
        panic!("ordinary profile problem was accepted as data");
    };
    assert_eq!(failure.code(), "adapter-unavailable");
    assert!(format!("{failure:?}").contains("0123456789abcdef0123456789abcdef"));
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn malformed_reserved_protocol_tuple_is_protocol_invalid_not_profile_data() {
    let (outcome, requests, _, _) = invoke(
        200,
        StatusCode::SERVICE_UNAVAILABLE,
        json!({
            "code":"adapter.contract.precondition-failed",
            "status":503,
            "title":"Effective contract precondition failed",
            "requestId":"0123456789abcdef0123456789abcdef"
        }),
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    let ProviderOutcome::Failure(failure) = outcome else {
        panic!("malformed protocol problem was accepted as data");
    };
    assert_eq!(failure.code(), "adapter-protocol-invalid");
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn exact_typed_protocol_problems_are_refused_without_becoming_data() {
    for (status, code, title, expected_failure) in [
        (
            StatusCode::PRECONDITION_FAILED,
            "adapter.contract.precondition-failed",
            "Effective contract precondition failed",
            "adapter-contract-drift",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "adapter.contract.unavailable",
            "Effective contract unavailable",
            "adapter-unavailable",
        ),
    ] {
        let (outcome, requests, _, _) = invoke(
            200,
            status,
            json!({
                "code":code,
                "status":status.as_u16(),
                "title":title,
                "requestId":"0123456789abcdef0123456789abcdef"
            }),
            Some("0123456789abcdef0123456789abcdef"),
        )
        .await;
        let ProviderOutcome::Failure(failure) = outcome else {
            panic!("typed protocol problem was accepted as data");
        };
        assert_eq!(failure.code(), expected_failure);
        assert!(format!("{failure:?}").contains("0123456789abcdef0123456789abcdef"));
        assert_eq!(requests.len(), 1);
    }
}

#[tokio::test]
async fn protocol_body_request_id_must_equal_the_adapter_header() {
    let (outcome, requests, _, _) = invoke(
        200,
        StatusCode::SERVICE_UNAVAILABLE,
        json!({
            "code":"adapter.contract.unavailable",
            "status":503,
            "title":"Effective contract unavailable",
            "requestId":"fedcba9876543210fedcba9876543210"
        }),
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    let ProviderOutcome::Failure(failure) = outcome else {
        panic!("protocol problem with split request identity was accepted as data");
    };
    assert_eq!(failure.code(), "adapter-protocol-invalid");
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn provider_rejects_an_undeclared_output_member_after_accepting_request_identity() {
    let (outcome, requests, _, _) = invoke(
        200,
        StatusCode::OK,
        json!({"unknownOutput":"must not reach the model"}),
        Some("0123456789abcdef0123456789abcdef"),
    )
    .await;
    let ProviderOutcome::Failure(failure) = outcome else {
        panic!("an output member outside the closed producer schema was accepted");
    };
    assert_eq!(failure.code(), "adapter-protocol-invalid");
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn profile_statuses_have_static_actionable_failure_classes_and_raw_trace() {
    for (status, expected) in [
        (StatusCode::BAD_REQUEST, "adapter-invalid-request"),
        (StatusCode::UNAUTHORIZED, "adapter-access-refused"),
        (StatusCode::FORBIDDEN, "adapter-access-refused"),
        (StatusCode::NOT_FOUND, "adapter-not-found"),
        (StatusCode::TOO_MANY_REQUESTS, "adapter-rate-limited"),
        (StatusCode::BAD_GATEWAY, "adapter-unavailable"),
    ] {
        let (outcome, requests, _, _) = invoke(
            200,
            status,
            json!({"code":"profile.problem","status":status.as_u16(),"title":"Static fixture"}),
            Some("0123456789abcdef0123456789abcdef"),
        )
        .await;
        let ProviderOutcome::Failure(failure) = outcome else {
            panic!("profile problem at {status} was accepted");
        };
        assert_eq!(failure.code(), expected, "status {status}");
        assert!(format!("{failure:?}").contains("0123456789abcdef0123456789abcdef"));
        assert_eq!(requests.len(), 1);
    }
}

#[tokio::test]
async fn bounded_response_and_omitted_empty_arguments_are_distinguished() {
    let (success, requests, _, _) = invoke_with_options(
        200,
        StatusCode::OK,
        json!({}),
        Some("0123456789abcdef0123456789abcdef"),
        4096,
        Map::new(),
    )
    .await;
    assert!(matches!(success, ProviderOutcome::Success { .. }));
    assert_eq!(requests.len(), 1);

    let (oversize, requests, _, _) = invoke_with_options(
        200,
        StatusCode::OK,
        json!({"padding":"x".repeat(256)}),
        Some("0123456789abcdef0123456789abcdef"),
        32,
        Map::new(),
    )
    .await;
    let ProviderOutcome::Failure(failure) = oversize else {
        panic!("oversize Adapter response was accepted");
    };
    assert_eq!(failure.code(), "adapter-response-too-large");
    assert!(format!("{failure:?}").contains("0123456789abcdef0123456789abcdef"));
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn runtime_admits_development_adapter_responses_only_in_development() {
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use registry_mcp::config::RuntimeConfig;
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
    use registry_platform_testing::{jwks_from_private_jwk, sign_compact_jwt_with_key};
    use std::os::unix::fs::PermissionsExt;
    use tower::ServiceExt;

    const RESOURCE: &str = "https://gateway.example.test/mcp";
    const ISSUER: &str = "https://issuer.example.test";
    const AUDIENCE: &str = "https://adapter.example.invalid/";
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let kid = key.kid.as_deref().unwrap();
    let contract = document(200);
    let operation_requests = Arc::new(Mutex::new(Vec::new()));
    // Two stand-in Adapters that differ only in the development marker, so
    // the production refusal can be pinned on the marker.
    let mut adapters = Vec::new();
    for response_posture in [Some("development"), None] {
        let state = AdapterState {
            runtime_contract: contract.clone(),
            contract_headers: Arc::new(Mutex::new(Vec::new())),
            operation_status: StatusCode::OK,
            operation_body: json!({}),
            request_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
            response_posture,
            operation_requests: Arc::clone(&operation_requests),
        };
        let adapter = Router::new()
            .route(&format!("/{CONTRACT_PATH}"), get(runtime_contract))
            .route("/records", get(operation))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, adapter).await.unwrap() });
        adapters.push((address, task));
    }
    let (marked, unmarked) = (adapters[0].0, adapters[1].0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = sign_compact_jwt_with_key(
        &key,
        "at+jwt",
        kid,
        json!({
            "iss": ISSUER, "sub": "fixture-subject", "aud": RESOURCE,
            "client_id": "chat-host", "scope": "fixture:read", "iat": now, "exp": now + 300,
        }),
    );
    // (posture, key source, Adapter, refused with this code)
    for (posture, source, address, refused) in [
        (
            Posture::Production,
            "static",
            marked,
            Some("adapter-protocol-invalid"),
        ),
        (Posture::Production, "static", unmarked, None),
        (Posture::Development, "test-issuer", marked, None),
    ] {
        let dir = tempfile::Builder::new()
            .permissions({
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::Permissions::from_mode(0o700)
            })
            .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let secrets = root.join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
        for (name, bytes) in [
            (
                "jwks",
                serde_json::to_vec(&jwks_from_private_jwk(&key)).unwrap(),
            ),
            ("audit-key", vec![7; 32]),
            ("machine-token", b"synthetic-adapter-machine-token".to_vec()),
        ] {
            let path = secrets.join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let contract_path = root.join("contract.json");
        std::fs::write(&contract_path, serde_json::to_vec(&contract).unwrap()).unwrap();
        let audit = root.join("audit.jsonl");
        let path = root.join("runtime.json");
        let config = json!({
            "apiVersion":"id.registrystack.org/formats/platform/mcp-runtime/v1alpha1",
            "kind":"PlatformMcpRuntimeConfig",
            "name":"Adapter runtime posture fixture",
            "listener":{"bind":"127.0.0.1:8110","tlsTermination":"loopback-plaintext","networkExposure":"private-address"},
            "secretProviders":{"file":{"root":secrets}},
            "resourceServer":{
                "resource":RESOURCE,
                "requiredScopes":["fixture:read"],
                "issuers":{
                    "main":{
                        "issuer":ISSUER,
                        "audience":RESOURCE,
                        "jwksSource":{"type":source,"documentRef":"secret:file/jwks"},
                        "algorithms":["ES256"],
                        "allowedClients":["chat-host"]
                    }
                }
            },
            "audit":{"hashKeyRef":"secret:file/audit-key","destination":"file","path":audit,"retentionDays":90},
            "rateLimits":{"perPrincipal":{"requestsPerMinute":30,"burst":10},"perClient":{"requestsPerMinute":600,"burst":100}},
            "bindings":[{"name":"records","tools":["read_records"],"provider":{
                "type":"adapter","baseUrl":format!("http://{address}/"),"contractFile":contract_path,
                "contractDigest":contract["digest"],"dataClass":"non-personal","audience":AUDIENCE,
                "machineTokenRef":"secret:file/machine-token",
                "operations":{"read_records":{"operation":"records.list","description":"Read records."}}
            }}]
        });
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let loaded = RuntimeConfig::load_with_posture(
            &path,
            DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            },
        )
        .unwrap();
        let app = registry_mcp::runtime::build_with_posture(&loaded)
            .await
            .unwrap();
        let ready = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ready")
                    .header("host", "gateway.example.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
        assert_eq!(
            ready.headers().contains_key("strict-transport-security"),
            posture == Posture::Production
        );
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("host", "gateway.example.test")
                    .header("authorization", format!("Bearer {token}"))
                    .header("accept", "application/json, text/event-stream")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
                            "name":"read_records","arguments":{"path":{},"query":{}}
                        }})
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 65_536).await.unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        let data = body
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap_or(&body);
        let reply: Value = serde_json::from_str(data).unwrap();
        assert_eq!(
            reply["result"]["isError"].as_bool().unwrap_or(false),
            refused.is_some(),
            "{reply}"
        );
        if let Some(code) = refused {
            assert_eq!(
                reply["result"]["structuredContent"]["error"]["code"], code,
                "{reply}"
            );
        }
        let text = std::fs::read_to_string(&audit).unwrap();
        let mark: Value = serde_json::from_str(text.lines().next().expect("tool audit")).unwrap();
        assert_eq!(mark["posture"], posture.as_str());
    }
    assert_eq!(operation_requests.lock().unwrap().len(), 3);
    for (_, task) in adapters {
        task.abort();
    }
}
