// SPDX-License-Identifier: Apache-2.0
//! `service.invoke-function/v1` over a loopback function host: one POST to the
//! one function the deployment binds, under the connection's own function-host
//! credential. That credential is never a product's, so the function holds no
//! record authority of its own.
use std::sync::Arc;

use registry_coordinator::{
    contracts::contract,
    external_http::{ExternalHttpConnection, ServiceFunctionConfig},
    protocol::{CallOutcome, Operation},
    runtime::{RuntimeConfig, API_VERSION, KIND},
};
use registry_platform_httputil::client::StaticToken;
use serde_json::{json, Value};
use wiremock::{
    matchers::{body_json, header, method, path},
    Mock, MockServer, ResponseTemplate,
};

const REQUEST_ID: &str = "synthetic-function-request-id";
const TOKEN: &str = "synthetic-function-host-token-canary";

fn response_schema() -> Value {
    json!({
        "type":"object", "required":["status","body"], "additionalProperties":false,
        "properties":{
            "status":{"type":"integer","minimum":100,"maximum":599},
            "body":{"anyOf":[{"type":"null"},{"type":"object","maxProperties":8}]}
        }
    })
}

fn function_authorization() -> Value {
    json!({
        "tokenEndpoint":"http://127.0.0.1:9999/token", "clientId":"coordinator-functions",
        "clientAssertionAudience":"http://127.0.0.1:9999",
        "signingKeyRef":"secret:file/function-client-key",
        "resource":"urn:registry:service:notices:functions",
        "scopes":["function:draft-notice"]
    })
}

fn binding(base: &str) -> Value {
    json!({
        "baseUrl":base, "function":"draft-notice",
        "authorization":function_authorization(),
        "responseSchema":response_schema()
    })
}

fn connection(base: &str) -> ExternalHttpConnection {
    let config: ServiceFunctionConfig = serde_json::from_value(binding(base)).unwrap();
    let tokens = Arc::new(StaticToken::new(TOKEN).unwrap());
    ExternalHttpConnection::service_function(&config, tokens).unwrap()
}

fn describe(outcome: &CallOutcome) -> String {
    match outcome {
        CallOutcome::Success(reply) => format!("success:{}", reply["status"]),
        CallOutcome::Uncertain { code } => format!("uncertain:{code}"),
        CallOutcome::Refused { code } => format!("refused:{code}"),
        CallOutcome::Retryable { code, .. } => format!("retryable:{code}"),
        CallOutcome::UncertainRetryable { code, .. } => format!("uncertain-retryable:{code}"),
        _ => "other".into(),
    }
}

fn body() -> Value {
    json!({"reference":"application-body-canary"})
}

#[tokio::test]
async fn a_call_posts_to_the_bound_function_with_the_function_host_credential() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/service/functions/draft-notice"))
        .and(header("idempotency-key", REQUEST_ID))
        .and(header("content-type", "application/json"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(body_json(body()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"draftId":"draft-001"})))
        .expect(1)
        .mount(&server)
        .await;
    let connection = connection(&format!("{}/service/", server.uri()));
    match connection.command(&body(), REQUEST_ID, false).await {
        CallOutcome::Success(reply) => {
            assert_eq!(reply, json!({"status":200,"body":{"draftId":"draft-001"}}));
            assert_eq!(
                contract(Operation::InvokeServiceFunction).check_output(&reply),
                Ok(())
            );
        }
        _ => panic!("the bound function answers"),
    }
    server.verify().await;
}

#[tokio::test]
async fn function_calls_send_accept_encoding_identity() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let result = connection(&server.uri())
        .command(&body(), REQUEST_ID, false)
        .await;
    assert!(matches!(result, CallOutcome::Success(_)));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0]
        .headers
        .get_all("accept-encoding")
        .iter()
        .eq(["identity"]));
}

async fn function_answer(response: ResponseTemplate, final_attempt: bool) -> CallOutcome {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .respond_with(response)
        .expect(1)
        .mount(&server)
        .await;
    connection(&server.uri())
        .command(&body(), REQUEST_ID, final_attempt)
        .await
}

#[tokio::test]
async fn gzip_function_answer_is_uncertain_function_answer_encoded() {
    // A gzipped empty JSON object would satisfy the schema if decoded.
    let gzip =
        b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xab\xae\x05\x00\x43\xbf\xa6\xa3\x02\x00\x00\x00";
    let mut failures = Vec::new();
    for (case, response) in [
        (
            "gzip",
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
                .set_body_bytes(gzip.as_slice()),
        ),
        (
            "middle field before the bounded read",
            ResponseTemplate::new(200)
                .append_header("content-encoding", "identity")
                .append_header("content-encoding", "br")
                .append_header("content-encoding", "identity")
                // One byte over the default maximumResponseBytes.
                .set_body_bytes(vec![0; 65_537]),
        ),
        (
            "mixed list",
            ResponseTemplate::new(409)
                .insert_header("content-encoding", "identity, , custom, identity")
                .set_body_json(json!({})),
        ),
    ] {
        let result = function_answer(response, false).await;
        if !matches!(&result, CallOutcome::Uncertain { code } if code == "function-answer-encoded")
        {
            failures.push((case, describe(&result)));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

#[tokio::test]
async fn identity_content_encoding_is_read() {
    let response = ResponseTemplate::new(200)
        .append_header("content-encoding", "identity")
        .append_header("content-encoding", ", \t IdEnTiTy \t, ,")
        .set_body_json(json!({"accepted":true}));
    let result = function_answer(response, false).await;
    assert!(
        matches!(&result, CallOutcome::Success(reply) if reply == &json!({"status":200,"body":{"accepted":true}})),
        "{}",
        describe(&result)
    );
}

#[tokio::test]
async fn encoded_503_keeps_its_status_class() {
    let response = ResponseTemplate::new(503)
        .insert_header("content-encoding", "gzip")
        .insert_header("retry-after", "6");
    assert!(matches!(
        function_answer(response.clone(), false).await,
        CallOutcome::UncertainRetryable { code, retry_after }
            if code == "external-unavailable" && retry_after == Some(std::time::Duration::from_secs(6))
    ));
    assert!(matches!(
        function_answer(response, true).await,
        CallOutcome::Uncertain { code } if code == "external-uncertain"
    ));

    // An explicit unknown outcome takes precedence even over a rate limit.
    let unknown = ResponseTemplate::new(429)
        .insert_header("registry-function-outcome", "unknown")
        .insert_header("content-encoding", "gzip");
    assert!(matches!(
        function_answer(unknown, false).await,
        CallOutcome::UncertainRetryable { code, .. } if code == "external-uncertain"
    ));
}

#[tokio::test]
async fn a_coordinator_attempt_sends_run_metadata_only_in_run_headers() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/machine/functions/draft-notice"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    let connection = connection(&format!("{}/api/machine/", server.uri()));
    let attempt = registry_coordinator::protocol::FunctionAttempt {
        run_id: "7d576349-0227-4715-b755-428f96c8206b".parse().unwrap(),
        step: "draft",
        number: 2,
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
    };
    assert!(matches!(
        connection
            .function_command(&body(), REQUEST_ID, false, &attempt)
            .await,
        CallOutcome::Success(_)
    ));
    let requests = server.received_requests().await.unwrap();
    let request = &requests[0];
    assert_eq!(
        request.headers["registry-run-id"],
        "7d576349-0227-4715-b755-428f96c8206b"
    );
    assert_eq!(request.headers["registry-run-step"], "draft");
    assert_eq!(request.headers["registry-run-attempt"], "2");
    assert!(request.headers["registry-run-timeout"]
        .to_str()
        .unwrap()
        .parse::<u128>()
        .is_ok_and(|millis| (1..=30_000).contains(&millis)));
    assert!(request
        .headers
        .keys()
        .all(|name| !name.as_str().starts_with("registry-call-")));
}

#[tokio::test]
async fn a_refusal_is_handed_to_the_interpretation_and_a_redirect_is_not_followed() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let refused = connection(&server.uri())
        .command(&body(), REQUEST_ID, false)
        .await;
    // The status reaches the pinned interpretation; the host claims no failure.
    assert!(
        matches!(&refused, CallOutcome::Success(reply) if reply["status"] == 403),
        "{}",
        describe(&refused)
    );

    let redirecting = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .respond_with(
            ResponseTemplate::new(307).insert_header("location", "/functions/publish-notice"),
        )
        .expect(1)
        .mount(&redirecting)
        .await;
    let redirected = connection(&redirecting.uri())
        .command(&body(), REQUEST_ID, false)
        .await;
    assert!(
        matches!(&redirected, CallOutcome::Uncertain { code } if code == "external-redirect"),
        "{}",
        describe(&redirected)
    );
    assert_eq!(redirecting.received_requests().await.unwrap().len(), 1);
}

#[test]
fn the_function_name_is_one_local_identifier() {
    for invalid in ["../admin", "draft/notice", "Draft", "", "a?b"] {
        let mut document = binding("https://functions.example.test/");
        document["function"] = json!(invalid);
        assert!(
            serde_json::from_value::<ServiceFunctionConfig>(document).is_err(),
            "{invalid}"
        );
    }
}

fn breg_connection() -> Value {
    json!({
        "type":"breg", "baseUrl":"http://127.0.0.1:9021", "profile":"coordinator",
        "authorization":{
            "tokenEndpoint":"http://127.0.0.1:9999/token",
            "clientAssertionAudience":"http://127.0.0.1:9999",
            "clientId":"coordinator-registry",
            "signingKeyRef":"secret:file/registry-client-key",
            "resource":"urn:example:registry",
            "scopes":["records:write"]
        }
    })
}

fn runtime_document() -> Value {
    let mut function = binding("http://127.0.0.1:9020/");
    function["type"] = json!("service-function");
    json!({
        "apiVersion":API_VERSION,"kind":KIND,
        "secretProviders":{"environment":{}},
        "database":{
            "runtimeUrlRef":"secret:env/COORDINATOR_FUNCTION_TEST_UNRESOLVED_DATABASE",
            "migrationUrlRef":"secret:env/COORDINATOR_FUNCTION_TEST_UNRESOLVED_DATABASE"
        },
        "namespace":"coordinator_function_test",
        "connections":{"notices":function, "registry":breg_connection()}
    })
}

fn load(document: &Value) -> registry_coordinator::Result<RuntimeConfig> {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().canonicalize().unwrap();
    let mut document = document.clone();
    document["secretProviders"]["file"] = json!({"root":directory});
    let path = directory.join("runtime.yaml");
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    RuntimeConfig::load(&path)
}

#[test]
fn the_bound_function_is_part_of_the_binding_digest() {
    let accepted = load(&runtime_document()).unwrap();
    let digest = accepted.binding_digest().unwrap();
    let mut changed = runtime_document();
    changed["connections"]["notices"]["function"] = json!("publish-notice");
    assert_ne!(load(&changed).unwrap().binding_digest().unwrap(), digest);
}

#[test]
fn a_service_function_connection_requires_its_own_credential() {
    let mut anonymous = runtime_document();
    anonymous["connections"]["notices"]
        .as_object_mut()
        .unwrap()
        .remove("authorization");
    assert!(load(&anonymous).is_err());

    let mut task = runtime_document();
    task["connections"]["notices"]["authorization"]["taskAuthority"] = json!({
        "baseUrl":"http://127.0.0.1:9022", "issuer":"https://identity.example.test",
        "subject":"coordinator", "exchangeAudience":"urn:example:tasks",
        "bootstrapResource":"urn:example:tasks"
    });
    let error = load(&task)
        .err()
        .expect("a function call cannot acquire task authority");
    assert!(
        error.field.as_deref().unwrap().contains("taskAuthority"),
        "{error:?}"
    );
}

#[test]
fn a_service_function_credential_is_never_a_product_credential() {
    // The function host token must not be one a product accepts, and the
    // connection must not reuse a product connection's client identity or key.
    for (member, value) in [
        ("resource", "urn:example:registry"),
        ("clientId", "coordinator-registry"),
        ("signingKeyRef", "secret:file/registry-client-key"),
    ] {
        let mut document = runtime_document();
        document["connections"]["notices"]["authorization"][member] = json!(value);
        let error = load(&document)
            .err()
            .unwrap_or_else(|| panic!("a reused product {member} is refused"));
        assert!(
            error
                .field
                .as_deref()
                .unwrap_or_default()
                .contains(&format!("/connections/notices/authorization/{member}")),
            "{member}: {error:?}"
        );
        assert!(
            error
                .suggested_action
                .as_deref()
                .is_some_and(|action| action.contains("registry")),
            "{member}: {error:?}"
        );
    }
}

/// A runtime whose function connection carries a static host key instead of
/// an OAuth client, the way `rstack dev` and an operator recipe supply one.
fn host_key_document(base: &str) -> Value {
    let mut document = runtime_document();
    let notices = &mut document["connections"]["notices"];
    notices["baseUrl"] = json!(base);
    notices.as_object_mut().unwrap().remove("authorization");
    notices["hostKeyRef"] = json!("secret:file/function-host-key");
    document
}

#[tokio::test]
async fn a_host_key_credential_is_sent_as_the_bearer_to_the_bound_function() {
    const HOST_KEY: &str = "synthetic-function-host-key-canary";
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .and(header(
            "authorization",
            format!("Bearer {HOST_KEY}").as_str(),
        ))
        .and(header("idempotency-key", REQUEST_ID))
        .and(body_json(body()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"draftId":"draft-001"})))
        .expect(1)
        .mount(&server)
        .await;
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().canonicalize().unwrap();
    let key = directory.join("function-host-key");
    std::fs::write(&key, HOST_KEY).unwrap();
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let mut document = host_key_document(&format!("{}/", server.uri()));
    document["connections"]
        .as_object_mut()
        .unwrap()
        .remove("registry");
    document["secretProviders"]["file"] = json!({"root":directory});
    let path = directory.join("runtime.yaml");
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    let config = RuntimeConfig::load(&path).unwrap();
    let adapters = registry_coordinator::adapters::HttpAdapters::new(&config).unwrap();
    let request = registry_coordinator::protocol::CallRequest {
        connection: "notices".into(),
        operation: Operation::InvokeServiceFunction,
        input: body(),
        idempotency_key: Some(REQUEST_ID.into()),
        operation_contract: None,
    };
    let outcome =
        registry_coordinator::protocol::AdapterSet::call_attempt(&adapters, &request, None, false)
            .await;
    assert!(
        matches!(&outcome, CallOutcome::Success(reply) if reply["status"] == 200),
        "{}",
        describe(&outcome)
    );
    server.verify().await;
}

#[test]
fn a_function_connection_names_exactly_one_credential() {
    assert!(load(&host_key_document("http://127.0.0.1:9020/")).is_ok());

    let mut both = host_key_document("http://127.0.0.1:9020/");
    both["connections"]["notices"]["authorization"] = function_authorization();
    let error = load(&both).err().expect("two credentials are refused");
    assert!(
        error
            .field
            .as_deref()
            .unwrap_or_default()
            .contains("/connections/notices"),
        "{error:?}"
    );

    let mut neither = host_key_document("http://127.0.0.1:9020/");
    neither["connections"]["notices"]
        .as_object_mut()
        .unwrap()
        .remove("hostKeyRef");
    assert!(
        load(&neither).is_err(),
        "an anonymous function connection is refused"
    );
}

#[test]
fn a_host_key_is_never_a_product_signing_key() {
    let mut document = host_key_document("http://127.0.0.1:9020/");
    document["connections"]["notices"]["hostKeyRef"] = json!("secret:file/registry-client-key");
    let error = load(&document)
        .err()
        .expect("a product signing key reused as a host key is refused");
    assert!(
        error
            .field
            .as_deref()
            .unwrap_or_default()
            .contains("/connections/notices/hostKeyRef"),
        "{error:?}"
    );
}

/// The refusal for one function resource, against the given runtime.
fn resource_refusal(mut document: Value, resource: &str) -> registry_coordinator::CoordinatorError {
    document["connections"]["notices"]["authorization"]["resource"] = json!(resource);
    load(&document)
        .err()
        .unwrap_or_else(|| panic!("the function resource {resource} is refused"))
}

#[test]
fn a_function_resource_is_compared_after_normalisation() {
    let mut document = runtime_document();
    document["connections"]["registry"]["authorization"]["resource"] =
        json!("https://breg.example.org");
    for spelling in [
        "https://breg.example.org/",
        "https://BREG.example.org",
        "HTTPS://breg.example.org",
        "https://breg.example.org:443/",
    ] {
        let error = resource_refusal(document.clone(), spelling);
        assert!(
            error
                .field
                .as_deref()
                .unwrap_or_default()
                .contains("/connections/notices/authorization/resource"),
            "{spelling}: {error:?}"
        );
        // The remedy names the colliding connection, never a value.
        let action = error.suggested_action.as_deref().unwrap_or_default();
        assert!(action.contains("registry"), "{spelling}: {action}");
        assert!(!action.contains("breg.example.org"), "{spelling}: {action}");
    }
    // Another path on the same origin is another resource.
    document["connections"]["notices"]["authorization"]["resource"] =
        json!("https://breg.example.org/functions");
    load(&document).unwrap();
}

#[test]
fn a_function_resource_is_never_a_casework_or_exchange_audience() {
    let mut document = runtime_document();
    document["connections"]["registry"]["authorization"]["taskAuthority"] = json!({
        "baseUrl":"https://casework.example.org", "issuer":"https://casework.example.org",
        "subject":"coordinator", "exchangeAudience":"https://issuer.example.org/oauth/token",
        "bootstrapResource":"urn:example:casework"
    });
    for audience in [
        "urn:example:casework",
        "https://issuer.example.org/oauth/token",
    ] {
        resource_refusal(document.clone(), audience);
    }
}

#[test]
fn a_function_resource_is_never_a_scheduling_messaging_or_external_audience() {
    let mut document = runtime_document();
    let connections = document["connections"].as_object_mut().unwrap();
    connections.insert(
        "bookings".into(),
        json!({
            "type":"scheduling", "baseUrl":"http://127.0.0.1:9022",
            "authorization":{
                "tokenEndpoint":"http://127.0.0.1:9999/token",
                "clientAssertionAudience":"http://127.0.0.1:9999",
                "clientId":"coordinator-bookings",
                "signingKeyRef":"secret:file/bookings-client-key",
                "resource":"urn:example:scheduling", "scopes":["scheduling:book"],
                "taskAuthority":{
                    "baseUrl":"https://casework.example.org", "issuer":"https://casework.example.org",
                    "subject":"coordinator", "exchangeAudience":"urn:example:exchange",
                    "bootstrapResource":"urn:example:casework"
                }
            },
            "observationAuthorization":{
                "tokenEndpoint":"http://127.0.0.1:9999/token",
                "clientAssertionAudience":"http://127.0.0.1:9999",
                "clientId":"coordinator-bookings",
                "signingKeyRef":"secret:file/bookings-client-key",
                "resource":"urn:example:scheduling", "scopes":["scheduling:read"]
            }
        }),
    );
    connections.insert(
        "letters".into(),
        json!({
            "type":"messaging", "baseUrl":"http://127.0.0.1:9023",
            "authorization":{
                "tokenEndpoint":"http://127.0.0.1:9999/token",
                "clientAssertionAudience":"http://127.0.0.1:9999",
                "clientId":"coordinator-letters",
                "signingKeyRef":"secret:file/letters-client-key",
                "resource":"urn:example:messaging", "scopes":["messaging:send"]
            }
        }),
    );
    connections.insert(
        "legacy".into(),
        json!({
            "type":"external-http", "baseUrl":"https://legacy.example.org/",
            "paths":["requests/status"], "commandPath":"requests",
            "authorization":{
                "tokenEndpoint":"http://127.0.0.1:9999/token",
                "clientAssertionAudience":"http://127.0.0.1:9999",
                "clientId":"coordinator-legacy",
                "signingKeyRef":"secret:file/legacy-client-key",
                "resource":"https://legacy.example.org", "scopes":["requests:create"]
            },
            "responseSchema":{"type":"object"}
        }),
    );
    load(&document).unwrap();
    for (audience, connection) in [
        // An observation credential shares its primary resource by rule.
        ("urn:example:scheduling", "bookings"),
        ("urn:example:messaging", "letters"),
        ("https://legacy.example.org/", "legacy"),
    ] {
        let error = resource_refusal(document.clone(), audience);
        let action = error.suggested_action.as_deref().unwrap_or_default();
        assert!(action.contains(connection), "{audience}: {action}");
    }
    let mut document = document.clone();
    document["connections"]["notices"]["authorization"]["clientId"] = json!("coordinator-letters");
    assert!(load(&document).is_err(), "a messaging client is refused");
}

#[test]
fn a_function_resource_is_never_the_coordinator_audience() {
    let example =
        include_str!("../../../products/coordinator/examples/delayed-follow-up/runtime.yaml");
    let function = "  drafts:\n    type: service-function\n    baseUrl: http://127.0.0.1:9020/\n    function: draft-notice\n    authorization:\n      tokenEndpoint: http://127.0.0.1:8090/token\n      clientAssertionAudience: http://127.0.0.1:8090\n      clientId: coordinator-functions\n      signingKeyRef: secret:file/function-key\n      resource: RESOURCE\n      scopes: [functions:invoke]\n    responseSchema: {type: object}\n";
    let write = |resource: &str| {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("runtime.yaml");
        let text = example.replacen(
            "connections:\n",
            &format!("connections:\n{}", function.replace("RESOURCE", resource)),
            1,
        );
        std::fs::write(&path, text).unwrap();
        RuntimeConfig::load(&path)
    };
    write("urn:example:notice-functions").unwrap();
    let error = write("urn:example:coordinator")
        .err()
        .expect("the Coordinator's own audience is refused");
    assert!(
        error
            .field
            .as_deref()
            .unwrap_or_default()
            .contains("/connections/drafts/authorization/resource"),
        "{error:?}"
    );
}

#[test]
fn a_taskauthority_refusal_names_the_service_function_remedy() {
    let mut document = runtime_document();
    document["connections"]["notices"]["authorization"]["taskAuthority"] = json!({
        "baseUrl":"http://127.0.0.1:9022", "issuer":"https://identity.example.test",
        "subject":"coordinator", "exchangeAudience":"urn:example:tasks",
        "bootstrapResource":"urn:example:tasks"
    });
    let error = load(&document).err().unwrap();
    let action = error.suggested_action.as_deref().unwrap_or_default();
    assert!(action.contains("service function"), "{action}");
    assert!(!action.contains("external GET"), "{action}");
}

/// Two distinct private signing keys.
const KEY: &str = registry_platform_testing::fixtures::ED25519_PRIVATE_JWK;
const OTHER_KEY: &str = registry_platform_testing::fixtures::ED25519_ROTATED_PRIVATE_JWK;

/// A runtime file in a private secret directory holding the named secrets.
fn with_secrets(document: &Value, secrets: &[(&str, &str)]) -> (tempfile::TempDir, RuntimeConfig) {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().canonicalize().unwrap();
    for (name, value) in secrets {
        let path = directory.join(name);
        std::fs::write(&path, value).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut document = document.clone();
    document["secretProviders"]["file"] = json!({"root":directory});
    let path = directory.join("runtime.yaml");
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    let config = RuntimeConfig::load(&path).unwrap();
    (root, config)
}

#[test]
fn the_same_signing_key_under_another_reference_is_refused_at_startup() {
    let shared = KEY;
    let (_root, config) = with_secrets(
        &runtime_document(),
        &[
            ("function-client-key", shared),
            ("registry-client-key", shared),
        ],
    );
    let error = registry_coordinator::adapters::HttpAdapters::new(&config)
        .err()
        .expect("one key behind two references is refused");
    assert!(error.message.contains("notices"), "{error:?}");
    assert!(error.message.contains("registry"), "{error:?}");
    assert!(!error.message.contains(shared));

    let (_root, config) = with_secrets(
        &runtime_document(),
        &[
            ("function-client-key", OTHER_KEY),
            ("registry-client-key", shared),
        ],
    );
    registry_coordinator::adapters::HttpAdapters::new(&config).unwrap();
}

fn call(operation: Operation, key: Option<&str>) -> registry_coordinator::protocol::CallRequest {
    registry_coordinator::protocol::CallRequest {
        connection: "notices".into(),
        operation,
        input: body(),
        idempotency_key: key.map(str::to_owned),
        operation_contract: None,
    }
}

#[tokio::test]
async fn the_runtime_routes_a_function_call_with_its_oauth_token_and_frozen_request_id() {
    use registry_coordinator::protocol::AdapterSet;
    let token = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(wiremock::matchers::body_string_contains(
            "resource=urn%3Aregistry%3Aservice%3Anotices%3Afunctions",
        ))
        .and(wiremock::matchers::body_string_contains(
            "scope=function%3Adraft-notice",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token":"fixture-function-token", "token_type":"Bearer", "expires_in":60,
            "issued_token_type":"urn:ietf:params:oauth:token-type:access_token"
        })))
        .mount(&token)
        .await;
    let host = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .and(header("authorization", "Bearer fixture-function-token"))
        .and(header("idempotency-key", REQUEST_ID))
        .and(body_json(body()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"draftId":"draft-001"})))
        .expect(1)
        .mount(&host)
        .await;
    let mut document = runtime_document();
    document["connections"]["notices"]["baseUrl"] = json!(format!("{}/", host.uri()));
    document["connections"]["notices"]["authorization"]["tokenEndpoint"] =
        json!(format!("{}/token", token.uri()));
    let (_root, config) = with_secrets(
        &document,
        &[
            ("function-client-key", OTHER_KEY),
            ("registry-client-key", KEY),
        ],
    );
    let adapters = registry_coordinator::adapters::HttpAdapters::new(&config).unwrap();
    let attempt = registry_coordinator::protocol::FunctionAttempt {
        run_id: "328536b1-5eb3-48c8-820b-c314c92b12ab".parse().unwrap(),
        step: "draft",
        number: 1,
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(30),
    };
    let outcome = adapters
        .call_function_attempt(
            &call(Operation::InvokeServiceFunction, Some(REQUEST_ID)),
            &attempt,
            false,
        )
        .await;
    assert!(
        matches!(&outcome, CallOutcome::Success(reply) if reply["status"] == 200),
        "{}",
        describe(&outcome)
    );
    // A call without its frozen request id, and any other operation on the
    // function connection, is refused before anything is sent.
    for (operation, key) in [
        (Operation::InvokeServiceFunction, None),
        (Operation::ExternalCommand, Some(REQUEST_ID)),
        (Operation::ExternalGet, None),
    ] {
        let refused = adapters.call(&call(operation, key)).await;
        assert!(
            matches!(&refused, CallOutcome::Refused { .. }),
            "{}: {}",
            operation.as_str(),
            describe(&refused)
        );
    }
    host.verify().await;
}

#[tokio::test]
async fn a_lost_acknowledgement_is_uncertain_and_the_same_request_id_is_sent_again() {
    use registry_coordinator::protocol::AdapterSet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const HOST_KEY: &str = "synthetic-function-host-key-canary";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut seen = Vec::new();
        for attempt in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = Vec::new();
            let mut chunk = [0_u8; 4096];
            while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = socket.read(&mut chunk).await.unwrap();
                assert!(read > 0);
                buffer.extend_from_slice(&chunk[..read]);
            }
            let head = String::from_utf8_lossy(&buffer).to_string();
            assert!(
                head.starts_with("POST /functions/draft-notice HTTP/1.1\r\n"),
                "{head}"
            );
            let key = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("idempotency-key")
                        .then(|| value.trim().to_owned())
                })
                .unwrap();
            seen.push(key);
            if attempt == 0 {
                drop(socket);
                continue;
            }
            let reply = br#"{"draftId":"draft-001"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.write_all(reply).await.unwrap();
            socket.shutdown().await.unwrap();
        }
        seen
    });
    let document = host_key_document(&format!("http://{address}/"));
    let (_root, config) = with_secrets(
        &document,
        &[
            ("function-host-key", HOST_KEY),
            ("registry-client-key", KEY),
        ],
    );
    let adapters = registry_coordinator::adapters::HttpAdapters::new(&config).unwrap();
    let request = call(Operation::InvokeServiceFunction, Some(REQUEST_ID));
    let first = adapters.call_attempt(&request, None, false).await;
    assert!(
        matches!(&first, CallOutcome::Uncertain { code } if code == "transport-uncertain"),
        "{}",
        describe(&first)
    );
    let second = adapters.call_attempt(&request, None, true).await;
    assert!(
        matches!(&second, CallOutcome::Success(reply) if reply["status"] == 200),
        "{}",
        describe(&second)
    );
    let seen = tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seen, [REQUEST_ID, REQUEST_ID]);
}

#[tokio::test]
async fn a_busy_answer_on_the_final_attempt_holds_instead_of_retrying() {
    use registry_coordinator::protocol::AdapterSet;
    const HOST_KEY: &str = "synthetic-function-host-key-canary";
    let host = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/functions/draft-notice"))
        .respond_with(ResponseTemplate::new(503))
        .expect(2)
        .mount(&host)
        .await;
    let (_root, config) = with_secrets(
        &host_key_document(&format!("{}/", host.uri())),
        &[
            ("function-host-key", HOST_KEY),
            ("registry-client-key", KEY),
        ],
    );
    let adapters = registry_coordinator::adapters::HttpAdapters::new(&config).unwrap();
    let request = call(Operation::InvokeServiceFunction, Some(REQUEST_ID));
    let early = adapters.call_attempt(&request, None, false).await;
    assert!(
        matches!(&early, CallOutcome::UncertainRetryable { code, .. } if code == "external-unavailable"),
        "{}",
        describe(&early)
    );
    let last = adapters.call_attempt(&request, None, true).await;
    assert!(
        matches!(&last, CallOutcome::Uncertain { code } if code == "external-uncertain"),
        "{}",
        describe(&last)
    );
    host.verify().await;
}

/// The diagnostics `check` reports for a runtime document, with their
/// related locations.
fn checked(document: &Value) -> Vec<registry_platform_yaml::Diagnostic> {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().canonicalize().unwrap();
    let mut document = document.clone();
    document["secretProviders"]["file"] = json!({"root":directory});
    let path = directory.join("runtime.yaml");
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    RuntimeConfig::check_file(&path, true).diagnostics
}

/// The one diagnostic at `path`, which must name `related` as the colliding
/// location.
fn collision(document: &Value, path: &str, related: &str) {
    let diagnostics = checked(document);
    let found = diagnostics
        .iter()
        .find(|diagnostic| diagnostic.path == path)
        .unwrap_or_else(|| panic!("no diagnostic at {path}: {diagnostics:#?}"));
    assert!(
        found.related.iter().any(|other| other.path == related),
        "{path} names {related}: {found:#?}"
    );
}

#[test]
fn a_credential_collision_names_the_colliding_member_as_related() {
    let mut document = runtime_document();
    document["connections"]["notices"]["authorization"]["resource"] = json!("urn:example:registry");
    collision(
        &document,
        "/connections/notices/authorization/resource",
        "/connections/registry/authorization/resource",
    );
}

#[test]
fn a_function_resource_is_compared_with_any_trailing_slash_and_urn_case() {
    let mut document = runtime_document();
    document["connections"]["registry"]["authorization"]["resource"] =
        json!("https://breg.example.org/v1");
    resource_refusal(document.clone(), "https://breg.example.org/v1/");
    document["connections"]["registry"]["authorization"]["resource"] =
        json!("urn:example:registry");
    resource_refusal(document.clone(), "URN:Example:registry");
    // The namespace-specific part of a URN keeps its case.
    document["connections"]["notices"]["authorization"]["resource"] = json!("urn:example:REGISTRY");
    load(&document).unwrap();
}

fn evaluation_connection(token: &str) -> Value {
    json!({
        "type":"evaluation", "protocol":"system-one", "baseUrl":"http://127.0.0.1:9024/",
        "model":"synthetic-model",
        "authorization":{"bearer":{"tokenRef":token, "principal":"coordinator"}}
    })
}

#[test]
fn a_host_key_is_never_an_evaluation_completion_or_event_key() {
    let mut document = host_key_document("http://127.0.0.1:9020/");
    document["connections"]["decide"] = evaluation_connection("secret:file/function-host-key");
    collision(
        &document,
        "/connections/notices/hostKeyRef",
        "/connections/decide/authorization/bearer/tokenRef",
    );

    let mut document = host_key_document("http://127.0.0.1:9020/");
    document["connections"]["review"] = json!({
        "type":"casework-review-producer", "baseUrl":"http://127.0.0.1:9025",
        "profile":"producer", "producer":"coordinator",
        "authorization":{
            "tokenEndpoint":"http://127.0.0.1:9999/token",
            "clientAssertionAudience":"http://127.0.0.1:9999",
            "clientId":"coordinator-review", "signingKeyRef":"secret:file/review-client-key",
            "resource":"urn:example:casework", "scopes":["casework:review"]
        },
        "completion":{"recipientBinding":"coordinator-v1", "hmacSha256KeyRef":"secret:file/function-host-key"}
    });
    collision(
        &document,
        "/connections/notices/hostKeyRef",
        "/connections/review/completion/hmacSha256KeyRef",
    );

    let mut document = host_key_document("http://127.0.0.1:9020/");
    document["eventSources"] = json!({"registry-events": {
        "source":"https://events.example.org",
        "triggers":{"notice-draft":{"on-change":{"hmacSha256KeyRef":"secret:file/function-host-key"}}}
    }});
    collision(
        &document,
        "/connections/notices/hostKeyRef",
        "/eventSources/registry-events/triggers/notice-draft/on-change/hmacSha256KeyRef",
    );
}

#[test]
fn a_host_key_is_never_a_deployment_key() {
    let example =
        include_str!("../../../products/coordinator/examples/delayed-follow-up/runtime.yaml");
    let function = "  drafts:\n    type: service-function\n    baseUrl: http://127.0.0.1:9020/\n    function: draft-notice\n    hostKeyRef: KEY\n    responseSchema: {type: object}\n";
    for (key, related) in [
        ("secret:file/audit-key", "/deployment/auditKeyRef"),
        ("secret:file/state-key-1", "/deployment/stateKeys/1/keyRef"),
        ("secret:file/admission-key", "/deployment/admissionKeyRef"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("runtime.yaml");
        std::fs::write(
            &path,
            example.replacen(
                "connections:\n",
                &format!("connections:\n{}", function.replace("KEY", key)),
                1,
            ),
        )
        .unwrap();
        let diagnostics = RuntimeConfig::check_file(&path, true).diagnostics;
        let found = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.path == "/connections/drafts/hostKeyRef")
            .unwrap_or_else(|| panic!("{key}: {diagnostics:#?}"));
        assert!(
            found.related.iter().any(|other| other.path == related),
            "{key}: {found:#?}"
        );
    }
}

#[test]
fn rotating_the_host_key_keeps_the_binding_and_changing_the_credential_kind_does_not() {
    let document = host_key_document("http://127.0.0.1:9020/");
    let digest = load(&document).unwrap().binding_digest().unwrap();
    let mut rotated = document.clone();
    rotated["connections"]["notices"]["hostKeyRef"] = json!("secret:file/function-host-key-2");
    assert_eq!(load(&rotated).unwrap().binding_digest().unwrap(), digest);
    assert_ne!(
        load(&runtime_document()).unwrap().binding_digest().unwrap(),
        digest
    );
}

#[test]
fn a_binary_key_elsewhere_in_the_runtime_does_not_stop_a_function_host_from_starting() {
    // Binary key files hold random bytes, NUL included. Comparing the
    // function host key with them must read them as bytes, not as text.
    let mut document = host_key_document("http://127.0.0.1:9020/");
    document["connections"]
        .as_object_mut()
        .unwrap()
        .remove("registry");
    document["connections"]["review"] = json!({
        "type":"casework-review-producer", "baseUrl":"http://127.0.0.1:9022",
        "profile":"coordinator-producer", "producer":"coordinator",
        "authorization":{
            "tokenEndpoint":"http://127.0.0.1:9999/token",
            "clientAssertionAudience":"http://127.0.0.1:9999",
            "clientId":"coordinator-producer",
            "signingKeyRef":"secret:file/review-client-key",
            "resource":"urn:example:review",
            "scopes":["casework:review"]
        },
        "completion":{
            "recipientBinding":"coordinator-v1",
            "hmacSha256KeyRef":"secret:file/review-completion-key"
        }
    });
    let (_root, config) = with_secrets(
        &document,
        &[
            ("function-host-key", "synthetic-function-host-key-canary"),
            ("review-client-key", KEY),
            (
                "review-completion-key",
                "binary\0completion-key-0123456789abcdef",
            ),
        ],
    );
    registry_coordinator::adapters::HttpAdapters::new(&config).unwrap();
}

#[test]
fn the_same_host_key_or_jwk_under_another_form_is_refused_at_startup() {
    const HOST_KEY: &str = "synthetic-function-host-key-canary";
    let mut document = host_key_document("http://127.0.0.1:9020/");
    document["connections"]["decide"] = evaluation_connection("secret:file/decision-token");
    let (_root, config) = with_secrets(
        &document,
        &[
            ("function-host-key", HOST_KEY),
            ("decision-token", HOST_KEY),
            ("registry-client-key", KEY),
        ],
    );
    let error = registry_coordinator::adapters::HttpAdapters::new(&config)
        .err()
        .expect("one host key behind two references is refused");
    assert!(error.message.contains("decide"), "{error:?}");

    // The host key is sent without its trailing newline, so a file that
    // differs only by that newline holds the same key.
    let host_key_line = format!("{HOST_KEY}\n");
    let (_root, config) = with_secrets(
        &document,
        &[
            ("function-host-key", &host_key_line),
            ("decision-token", HOST_KEY),
            ("registry-client-key", KEY),
        ],
    );
    let error = registry_coordinator::adapters::HttpAdapters::new(&config)
        .err()
        .expect("a host key and the same key without its newline are refused");
    assert!(error.message.contains("decide"), "{error:?}");

    // The same JWK written again with its members in another order and
    // spacing is the same key.
    let parsed: serde_json::Map<String, Value> = serde_json::from_str(KEY).unwrap();
    let reordered =
        serde_json::to_string_pretty(&parsed.into_iter().rev().collect::<serde_json::Map<_, _>>())
            .unwrap();
    assert_ne!(reordered, KEY);
    let (_root, config) = with_secrets(
        &runtime_document(),
        &[
            ("function-client-key", &reordered),
            ("registry-client-key", KEY),
        ],
    );
    assert!(registry_coordinator::adapters::HttpAdapters::new(&config).is_err());
}
