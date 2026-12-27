// SPDX-License-Identifier: Apache-2.0
use std::{sync::Arc, time::Duration};

use registry_coordinator::{
    contracts::contract,
    external_http::{ExternalHttpConfig, ExternalHttpConnection, ServiceFunctionConfig},
    protocol::{CallOutcome, Operation},
};
use registry_platform_httputil::client::{BearerToken, StaticToken, TokenError, TokenProvider};
use serde_json::json;
use wiremock::{
    matchers::{header, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

fn config(base: &str) -> ExternalHttpConfig {
    serde_json::from_value(json!({
        "baseUrl":base,
        "paths":["offices"],
        "queryParameters":["district"],
        "responseSchema":{
            "type":"object", "required":["status","body"], "additionalProperties":false,
            "properties":{
                "status":{"type":"integer","minimum":100,"maximum":599},
                "body":{"anyOf":[{"type":"null"},{
                    "type":"object","required":["items"],"additionalProperties":false,
                    "properties":{"items":{"type":"array","maxItems":10,"items":{
                        "type":"object","required":["id"],"additionalProperties":false,
                        "properties":{"id":{"type":"string","maxLength":64}}
                    }}}
                }]}
            }
        }
    }))
    .unwrap()
}

fn connection(config: &ExternalHttpConfig) -> ExternalHttpConnection {
    ExternalHttpConnection::new(config, None).unwrap()
}

fn authorization() -> registry_coordinator::runtime::AuthorizationConfig {
    serde_json::from_value(json!({
        "tokenEndpoint":"http://127.0.0.1:9999/token", "clientId":"directory-reader",
        "clientAssertionAudience":"http://127.0.0.1:9999",
        "signingKeyRef":"secret:file/directory-reader", "resource":"https://directory.example.test",
        "scopes":["directory.read"]
    }))
    .unwrap()
}

#[tokio::test]
async fn function_outcome_is_checked_before_the_http_status() {
    const KEY: &str = "synthetic-request-key";
    const OUTCOME: &str = "registry-function-outcome";
    const UNKNOWN: &[(&str, &str)] = &[(OUTCOME, "unknown")];
    let refusal = json!({"reason":"not-eligible"});
    for (status, markers, final_attempt, expected) in [
        (400, UNKNOWN, false, "retry"),
        (400, UNKNOWN, true, "hold"),
        (409, UNKNOWN, false, "retry"),
        (409, UNKNOWN, true, "hold"),
        (422, UNKNOWN, false, "retry"),
        (429, UNKNOWN, false, "retry"),
        (409, &[], false, "response"),
        (
            409,
            &[(OUTCOME, "not-unknown, unknown-ish")],
            false,
            "response",
        ),
        (
            409,
            &[("Registry-Function-Outcome", "unknown")],
            false,
            "retry",
        ),
        (409, &[(OUTCOME, "UNKNOWN")], true, "hold"),
        (
            409,
            &[(OUTCOME, "known, \t UnKnOwN \t, other")],
            false,
            "retry",
        ),
        (
            409,
            &[(OUTCOME, "known"), (OUTCOME, "unknown")],
            false,
            "retry",
        ),
        (503, &[], false, "unavailable"),
        (503, &[], true, "hold"),
        (503, UNKNOWN, false, "unavailable"),
    ] {
        let server = MockServer::start().await;
        let mut response = ResponseTemplate::new(status).insert_header("retry-after", "6");
        if matches!(status, 409 | 422) {
            response = response.set_body_json(&refusal);
        }
        for &(name, value) in markers {
            response = response.append_header(name, value);
        }
        Mock::given(method("POST"))
            .and(path("/functions/draft"))
            .and(header("idempotency-key", KEY))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        let cfg: ServiceFunctionConfig = serde_json::from_value(json!({
            "baseUrl":server.uri(), "function":"draft",
            "hostKeyRef":"secret:file/function-host-key", "responseSchema":{"type":"object"}
        }))
        .unwrap();
        let tokens = Arc::new(StaticToken::new("synthetic-host-key").unwrap());
        let connection = ExternalHttpConnection::service_function(&cfg, tokens).unwrap();
        let result = connection.command(&json!({}), KEY, final_attempt).await;
        assert!(
            match (expected, &result) {
                ("retry", CallOutcome::UncertainRetryable { code, retry_after }) =>
                    code == "external-uncertain" && *retry_after == Some(Duration::from_secs(6)),
                ("unavailable", CallOutcome::UncertainRetryable { code, retry_after }) =>
                    code == "external-unavailable" && *retry_after == Some(Duration::from_secs(6)),
                ("hold", CallOutcome::Uncertain { code }) => code == "external-uncertain",
                ("response", CallOutcome::Success(reply)) =>
                    *reply == json!({"status":status,"body":refusal}),
                _ => false,
            },
            "HTTP {status}, markers {markers:?}, final attempt {final_attempt}: expected {expected}"
        );
        server.verify().await;
    }
}

#[tokio::test]
async fn generic_commands_ignore_the_function_outcome_header() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/orders"))
        .respond_with(
            ResponseTemplate::new(409).insert_header("registry-function-outcome", "unknown"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let cfg: ExternalHttpConfig = serde_json::from_value(json!({
        "baseUrl":server.uri(),"paths":["orders"],"commandPath":"orders",
        "responseSchema":{"type":"object"}
    }))
    .unwrap();
    let result = connection(&cfg)
        .command(&json!({}), "synthetic-request-key", false)
        .await;
    assert!(
        matches!(result, CallOutcome::Success(reply) if reply == json!({"status":409,"body":null}))
    );
    server.verify().await;
    server.reset().await;

    // An unreadable external reply keeps the generic invalid-response code.
    Mock::given(method("POST"))
        .and(path("/orders"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
                .set_body_bytes(vec![0x1f, 0x8b]),
        )
        .expect(1)
        .mount(&server)
        .await;
    let result = connection(&cfg)
        .command(&json!({}), "synthetic-request-key", false)
        .await;
    assert!(matches!(
        result, CallOutcome::Uncertain { code } if code == "external-invalid-response"
    ));
    server.verify().await;
    let requests = server.received_requests().await.unwrap();
    assert!(!requests[0].headers.contains_key("accept-encoding"));
}

#[tokio::test]
async fn lookup_preserves_deployment_prefix_and_encodes_query_as_data() {
    let server = MockServer::start().await;
    for suffix in ["/directory/v2", "/directory/v2/"] {
        Mock::given(method("GET"))
            .and(path("/directory/v2/offices"))
            .and(query_param(
                "district",
                "north &south=http://elsewhere.test/?x=1",
            ))
            .and(header("accept", "application/json"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"items":[{"id":"office-1"}]})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let config = config(&format!("{}{suffix}", server.uri()));
        match connection(&config)
            .get(
                &json!({"path":"offices","query":{"district":"north &south=http://elsewhere.test/?x=1"}}),
                false,
            )
            .await
        {
            CallOutcome::Success(reply) => {
                assert_eq!(reply, json!({"status":200,"body":{"items":[{"id":"office-1"}]}}));
                assert_eq!(contract(Operation::ExternalGet).check_output(&reply), Ok(()));
            }
            _ => panic!("the configured read succeeds"),
        }
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn runtime_input_cannot_supply_destinations_headers_or_unreviewed_scope() {
    let server = MockServer::start().await;
    let connection = connection(&config(&server.uri()));
    for input in [
        json!({"path":"https://elsewhere.test/offices"}),
        json!({"path":"//elsewhere.test/offices"}),
        json!({"path":"../offices"}),
        json!({"path":"/offices"}),
        json!({"path":"offices?district=north"}),
        json!({"path":"offices","headers":{"authorization":"secret-canary"}}),
        json!({"path":"offices","method":"POST"}),
        json!({"path":"offices","baseUrl":"https://elsewhere.test"}),
        json!({"path":"offices","query":{"token":"secret-canary"}}),
        json!({"path":"offices","query":{"district":[]}}),
        json!({"path":"offices","query":{"district":"x".repeat(1025)}}),
    ] {
        assert!(matches!(connection.get(&input, false).await,
            CallOutcome::Refused { code } if code == "external-invalid-command"));
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn completed_http_statuses_remain_available_to_workflow_branches() {
    let server = MockServer::start().await;
    let connection = connection(&config(&server.uri()));
    // Only the busy and failing gateway statuses are retried; every other
    // status reaches the workflow on the first attempt.
    for status in [200, 400, 404, 500, 501] {
        Mock::given(method("GET"))
            .and(path("/offices"))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({"items":[]})))
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            matches!(connection.get(&json!({"path":"offices"}), false).await,
            CallOutcome::Success(reply) if reply == json!({"status":status,"body":{"items":[]}}))
        );
        server.verify().await;
        server.reset().await;
    }
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    assert!(
        matches!(connection.get(&json!({"path":"offices"}), false).await,
        CallOutcome::Success(reply) if reply == json!({"status":404,"body":null}))
    );
}

#[tokio::test]
async fn busy_or_failing_gateways_are_retried_until_the_final_attempt() {
    let server = MockServer::start().await;
    let connection = connection(&config(&server.uri()));
    for (status, code) in [
        (429, "external-rate-limited"),
        (502, "external-unavailable"),
        (503, "external-unavailable"),
        (504, "external-unavailable"),
    ] {
        // A gateway's own error page is not JSON; an attempt that will be
        // retried reports the status without reading it.
        for (retry_after, expected) in [
            (None, None),
            (Some("0"), Some(Duration::ZERO)),
            (Some("120"), Some(Duration::from_secs(120))),
            (Some("86400"), Some(Duration::from_secs(86_400))),
        ] {
            let mut response =
                ResponseTemplate::new(status).set_body_string("<html>gateway busy</html>");
            if let Some(value) = retry_after {
                response = response.insert_header("retry-after", value);
            }
            Mock::given(method("GET"))
                .and(path("/offices"))
                .respond_with(response)
                .expect(1)
                .mount(&server)
                .await;
            match connection.get(&json!({"path":"offices"}), false).await {
                CallOutcome::Retryable {
                    code: reported,
                    retry_after,
                } => {
                    assert_eq!(reported, code, "status {status}");
                    assert_eq!(retry_after, expected, "status {status}, {retry_after:?}");
                }
                _ => panic!("status {status} is retried before the final attempt"),
            }
            server.verify().await;
            server.reset().await;
        }
        // An unsupported wait cannot be silently discarded to retry sooner.
        for retry_after in ["86401", "Wed, 21 Oct 2026 07:28:00 GMT", "invalid"] {
            Mock::given(method("GET"))
                .and(path("/offices"))
                .respond_with(
                    ResponseTemplate::new(status)
                        .insert_header("retry-after", retry_after)
                        .set_body_string("<html>gateway busy</html>"),
                )
                .expect(1)
                .mount(&server)
                .await;
            assert!(matches!(
                connection.get(&json!({"path":"offices"}), false).await,
                CallOutcome::Refused { code } if code == "external-unusable-retry-after"
            ));
            server.verify().await;
            server.reset().await;
        }
        // The final attempt delivers the status to the workflow, held to the
        // configured response schema as every other reply is.
        Mock::given(method("GET"))
            .and(path("/offices"))
            .respond_with(ResponseTemplate::new(status).insert_header("retry-after", "120"))
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            matches!(connection.get(&json!({"path":"offices"}), true).await,
            CallOutcome::Success(reply) if reply == json!({"status":status,"body":null})),
            "status {status} reaches the workflow on the final attempt"
        );
        server.verify().await;
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/offices"))
            .respond_with(
                ResponseTemplate::new(status).set_body_string("<html>gateway busy</html>"),
            )
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            matches!(connection.get(&json!({"path":"offices"}), true).await,
            CallOutcome::Refused { code } if code == "external-invalid-response"),
            "a final status {status} with a body outside the schema is refused"
        );
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn redirects_do_not_follow_or_leak_a_configured_credential() {
    let server = MockServer::start().await;
    let target = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/offices"))
        .and(header("authorization", "Bearer synthetic-directory-token"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", target.uri()))
        .expect(1)
        .mount(&server)
        .await;
    let mut config = config(&server.uri());
    config.authorization = Some(authorization());
    let tokens = Arc::new(StaticToken::new("synthetic-directory-token").unwrap());
    let connection = ExternalHttpConnection::new(&config, Some(tokens)).unwrap();
    assert!(
        matches!(connection.get(&json!({"path":"offices"}), false).await,
        CallOutcome::Refused { code } if code == "external-redirect")
    );
    assert!(target.received_requests().await.unwrap().is_empty());
    server.verify().await;
}

#[tokio::test]
async fn invalid_shape_and_duplicate_json_are_not_released() {
    let server = MockServer::start().await;
    let mut config = config(&server.uri());
    config.maximum_response_bytes = 128.try_into().unwrap();
    let connection = connection(&config);
    for response in [
        ResponseTemplate::new(200).set_body_string("not-json-sensitive-canary"),
        ResponseTemplate::new(200).set_body_string(r#"{"items":[],"items":[{"id":"different"}]}"#),
        ResponseTemplate::new(200).set_body_json(json!({"items":[{"id":7}]})),
        ResponseTemplate::new(200)
            .set_body_json(json!({"items":[],"sensitiveCanary":"must-not-release"})),
    ] {
        Mock::given(method("GET"))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            matches!(connection.get(&json!({"path":"offices"}), false).await,
            CallOutcome::Refused { code } if code == "external-invalid-response")
        );
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn a_service_that_needs_some_seconds_is_waited_for() {
    let server = MockServer::start().await;
    Mock::given(path("/offices"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"items":[]}))
                .set_delay(Duration::from_secs(3)),
        )
        .expect(2)
        .mount(&server)
        .await;
    let mut document = serde_json::to_value(config(&server.uri())).unwrap();
    document["commandPath"] = json!("offices");
    let connection = connection(&serde_json::from_value(document).unwrap());
    let (path, body) = (json!({"path":"offices"}), json!({}));
    let (read, command) = tokio::join!(
        connection.get(&path, false),
        connection.command(&body, "synthetic-request-key", false),
    );
    for answer in [read, command] {
        assert!(matches!(answer, CallOutcome::Success(reply) if reply["status"] == 200));
    }
}

#[tokio::test]
async fn one_attempt_has_a_bounded_deadline_and_no_internal_retry() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"items":[]}))
                .set_delay(Duration::from_secs(60)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let mut config = config(&server.uri());
    config.attempt_timeout_milliseconds = 2000.try_into().unwrap();
    let connection = connection(&config);
    let started = std::time::Instant::now();
    assert!(
        matches!(connection.get(&json!({"path":"offices"}), false).await,
        CallOutcome::Retryable { code, .. } if code == "external-unavailable")
    );
    // Allow scheduler contention in the parallel suite while proving that the
    // configured deadline, not the usual ten seconds, cancels the receiver.
    assert!(started.elapsed() < Duration::from_secs(9));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

struct SlowTokens;

#[async_trait::async_trait]
impl TokenProvider for SlowTokens {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        tokio::time::sleep(Duration::from_secs(10)).await;
        BearerToken::new("synthetic-token")
    }
}

#[tokio::test]
async fn the_attempt_deadline_includes_credential_acquisition() {
    let server = MockServer::start().await;
    let mut config = config(&server.uri());
    config.authorization = Some(authorization());
    config.attempt_timeout_milliseconds = 80.try_into().unwrap();
    let connection = ExternalHttpConnection::new(&config, Some(Arc::new(SlowTokens))).unwrap();
    let started = std::time::Instant::now();
    assert!(
        matches!(connection.get(&json!({"path":"offices"}), false).await,
        CallOutcome::Retryable { code, .. } if code == "external-unavailable")
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn streamed_bodies_are_bounded_without_a_content_length_header() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn body_with_size(size: usize) -> String {
        let mut body = json!({"items":[{"id":"x".repeat(64)},{"id":""}]});
        let encoded = serde_json::to_string(&body).unwrap();
        let padding = size.checked_sub(encoded.len()).unwrap();
        assert!(
            padding <= 64,
            "the padding stays within the response schema"
        );
        body["items"][1]["id"] = json!("x".repeat(padding));
        let encoded = serde_json::to_string(&body).unwrap();
        assert_eq!(encoded.len(), size);
        encoded
    }

    async fn chunked_server(bodies: Vec<String>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for body in bodies {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 4096];
                let mut received = 0;
                loop {
                    let read = socket.read(&mut request[received..]).await.unwrap();
                    assert!(read > 0, "the client sends complete request headers");
                    received += read;
                    if request[..received].windows(4).any(|end| end == b"\r\n\r\n") {
                        break;
                    }
                    assert!(
                        received < request.len(),
                        "the client request headers stay bounded"
                    );
                }
                assert!(request[..received].starts_with(b"GET /offices HTTP/1.1\r\n"));
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    body.len(),
                    body
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            }
        });
        (format!("http://{address}"), server)
    }

    let within_limit_body = body_with_size(128);
    let expected_body: serde_json::Value = serde_json::from_str(&within_limit_body).unwrap();
    let oversized_body = body_with_size(129);
    let (base, server) = chunked_server(vec![within_limit_body, oversized_body]).await;
    let mut config = config(&base);
    config.maximum_response_bytes = 128.try_into().unwrap();
    let connection = connection(&config);
    assert!(matches!(
        connection.get(&json!({"path":"offices"}), false).await,
        CallOutcome::Success(reply) if reply == json!({"status":200,"body":expected_body})
    ));
    assert!(
        matches!(connection.get(&json!({"path":"offices"}), false).await,
        CallOutcome::Refused { code } if code == "external-response-too-large")
    );
    server.await.unwrap();
}

#[tokio::test]
async fn metadata_targets_are_refused_before_acquiring_credentials() {
    let mut config = config("https://169.254.169.254");
    config.authorization = Some(authorization());
    let connection = ExternalHttpConnection::new(&config, Some(Arc::new(SlowTokens))).unwrap();
    assert!(
        matches!(connection.get(&json!({"path":"offices"}), false).await,
        CallOutcome::Refused { code } if code == "external-destination-refused")
    );
}

#[cfg(feature = "schema")]
#[test]
fn external_config_schema_declares_safe_defaults_and_bounded_sets() {
    let schema = serde_json::to_value(schemars::schema_for!(ExternalHttpConfig)).unwrap();
    assert_eq!(
        schema["properties"]["attemptTimeoutMilliseconds"]["default"],
        10_000
    );
    assert_eq!(
        schema["properties"]["maximumResponseBytes"]["default"],
        65536
    );
    assert_eq!(schema["properties"]["paths"]["uniqueItems"], true);
    assert_eq!(
        schema["properties"]["responseSchema"]["x-registry-foreign"],
        "json-schema-2020-12"
    );
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let original = serde_json::to_value(config("https://directory.example.test")).unwrap();
    assert!(validator.is_valid(&original));
    let mut largest = original.clone();
    largest["maximumResponseBytes"] = json!(1_048_576);
    assert!(validator.is_valid(&largest));
    serde_json::from_value::<ExternalHttpConfig>(largest)
        .unwrap()
        .validate()
        .unwrap();
    for (field, value) in [
        ("attemptTimeoutMilliseconds", json!(0)),
        ("attemptTimeoutMilliseconds", json!(120_001)),
        ("maximumResponseBytes", json!(0)),
        ("maximumResponseBytes", json!(1_048_577)),
        ("paths", json!([])),
        ("baseUrl", json!("https://directory.example.test\n")),
        ("baseUrl", json!("https://directory.example.test\\offices")),
    ] {
        let mut document = original.clone();
        document[field] = value;
        assert!(!validator.is_valid(&document));
        assert!(serde_json::from_value::<ExternalHttpConfig>(document)
            .map_or(true, |config| config.validate().is_err()));
    }
}

#[test]
fn offline_contract_refuses_unsafe_urls_paths_and_external_schema_fetches() {
    let original = config("https://directory.example.test/institution");
    original.validate().unwrap();
    for base in [
        "http://10.0.0.1/",
        "http://localhost/",
        "https://user:secret@directory.example.test/",
        "https://directory.example.test/?token=secret",
        "https://directory.example.test/#fragment",
    ] {
        let mut config = original.clone();
        config.base_url = base.parse().unwrap();
        assert!(config.validate().is_err());
    }
    for path in [
        "../offices",
        "/offices",
        "offices?district=north",
        "offices//north",
        "offices\\north",
    ] {
        let mut config = original.clone();
        config.paths =
            registry_platform_yaml::UniqueList::new(vec![path.parse().unwrap()]).unwrap();
        assert!(config.validate().is_err());
    }
    let mut config = original.clone();
    config.response_schema =
        registry_platform_yaml::ForeignValue(json!({"$ref":"https://schemas.example.test/read"}));
    assert!(config.validate().is_err());
    for field in ["paths", "queryParameters"] {
        let mut document = serde_json::to_value(&original).unwrap();
        let first = document[field][0].clone();
        document[field] = json!([first, first]);
        assert!(serde_json::from_value::<ExternalHttpConfig>(document).is_err());
    }
    for base in [
        " https://directory.example.test",
        "https://directory.example.test\n",
        "https://directory.example.test\\offices",
    ] {
        let mut document = serde_json::to_value(&original).unwrap();
        document["baseUrl"] = json!(base);
        assert!(serde_json::from_value::<ExternalHttpConfig>(document).is_err());
    }
    assert!(ExternalHttpConnection::new(
        &original,
        Some(Arc::new(StaticToken::new("synthetic-token").unwrap()))
    )
    .is_err());
    let mut private = original.clone();
    private.authorization = Some(authorization());
    assert!(ExternalHttpConnection::new(&private, None).is_err());
    private.authorization.as_mut().unwrap().resource = "sensitive-invalid-resource-canary".into();
    let error = private.validate().unwrap_err();
    assert!(!error
        .to_string()
        .contains("sensitive-invalid-resource-canary"));
}

// Transport selection. These pin the destinations a reviewed external
// connection admits and how a refused or unreachable one is answered, whatever
// selects the transport.

#[test]
fn external_destinations_admit_https_and_numeric_loopback_http_only() {
    for base in [
        "https://directory.example.test/",
        "https://10.0.0.8/",
        "https://[fd00::8]/",
        "http://127.0.0.1:8080/",
        "http://127.1.2.3/",
        "http://[::1]:8080/",
        "http://[::ffff:127.0.0.1]:8080/",
    ] {
        config(base)
            .validate()
            .unwrap_or_else(|_| panic!("{base} is admitted"));
    }
    for base in [
        "http://localhost:8080/",
        "http://directory.example.test/",
        "http://10.0.0.1/",
        "http://192.168.1.4/",
        "http://user@127.0.0.1/",
        "ftp://directory.example.test/",
    ] {
        let mut admitted = config("https://directory.example.test/");
        admitted.base_url = base.parse().unwrap();
        assert!(admitted.validate().is_err(), "{base} is refused");
    }
}

#[tokio::test]
async fn a_mapped_metadata_address_is_refused_before_acquiring_credentials() {
    let mut config = config("https://[::ffff:169.254.169.254]");
    config.authorization = Some(authorization());
    let connection = ExternalHttpConnection::new(&config, Some(Arc::new(SlowTokens))).unwrap();
    assert!(
        matches!(connection.get(&json!({"path":"offices"}), false).await,
        CallOutcome::Refused { code } if code == "external-destination-refused")
    );
}

#[tokio::test]
async fn an_unresolvable_destination_is_unavailable_not_refused() {
    let connection = connection(&config("https://coordinator-transport.invalid"));
    assert!(matches!(
        connection.get(&json!({"path":"offices"}), false).await,
        CallOutcome::Retryable { code, .. } if code == "external-unavailable"
    ));
}
