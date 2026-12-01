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
        "resource":"urn:example:notice-functions",
        "scopes":["functions:invoke"]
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
                .is_some_and(|action| action.contains("product")),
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
