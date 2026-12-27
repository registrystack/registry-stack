// SPDX-License-Identifier: Apache-2.0

#[path = "support/serve.rs"]
mod support;

use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_testing::{
    ExchangeProfile, ReservedPort, TestActorKind, TestAuthorizationServer, TestClient,
};
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{io::AsyncReadExt as _, sync::oneshot};

#[tokio::test]
async fn serve_reaches_readiness_and_stops_gracefully_on_sigterm() {
    let scratch = private_scratch().expect("serve scratch directory");
    let port = ReservedPort::new();
    let address = port.address();
    let resource = format!("http://localhost:{}/mcp", address.port());
    let gateway_key =
        generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("gateway fixture private key");
    let issuer_key =
        generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("issuer fixture private key");
    let registry_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind blocking registry fixture");
    let registry_address = registry_listener
        .local_addr()
        .expect("blocking registry fixture address");
    let (registry_entered_tx, registry_entered_rx) = oneshot::channel();
    let (registry_release_tx, registry_release_rx) = oneshot::channel();
    let registry = tokio::spawn(async move {
        let (mut stream, _) = registry_listener
            .accept()
            .await
            .expect("accept gateway registry request");
        let mut request = [0_u8; 4096];
        let read = stream
            .read(&mut request)
            .await
            .expect("read gateway registry request");
        assert!(read > 0, "gateway registry request is not empty");
        let _ = registry_entered_tx.send(());
        let _ = registry_release_rx.await;
    });
    let issuer = TestAuthorizationServer::builder()
        .with_signing_key(issuer_key)
        .client(TestClient::new("chat-host").with_resource(&resource))
        .client(
            TestClient::new("citizen-gateway")
                .with_public_jwk(gateway_key.public())
                .with_resource(&resource)
                .with_resource("urn:example:breg")
                .with_actor_kind(TestActorKind::Agent)
                .with_service_subject("gateway-service"),
        )
        .exchange_profile(ExchangeProfile::Conformant)
        .start()
        .await;
    let runtime = support::write_runtime(
        scratch.path(),
        address,
        &issuer.issuer(),
        &issuer.jwks_uri(),
        &issuer.token_endpoint(),
        &format!("http://{registry_address}/"),
        &gateway_key,
    );
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_registry-mcp"));
    let mut service = support::ServiceProcess::start(&binary, &runtime);

    service
        .wait_until_ready(&format!("http://{address}/ready"))
        .await;
    let ready = registry_platform_httputil::reqwest_client()
        .get(format!("http://{address}/ready"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready.headers()["registry-posture"], "development");
    assert!(!ready
        .headers()
        .contains_key(reqwest::header::STRICT_TRANSPORT_SECURITY));
    let body: serde_json::Value = ready.json().await.unwrap();
    assert_eq!(body["posture"], "development");
    let settings = body["developmentSettings"].as_array().unwrap();
    for pointer in [
        "/resourceServer/resource",
        "/resourceServer/issuers/main/allowInsecureHttp",
    ] {
        assert!(settings.iter().any(|setting| setting["pointer"] == pointer));
    }
    let expires_at = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs(),
    )
    .expect("time fits")
        + 300;
    let token = issuer.issue_access_token(
        "chat-host",
        "serve-smoke-caller",
        &resource,
        "citizen:self",
        expires_at,
    );
    let mut request = tokio::spawn({
        let endpoint = format!("http://{address}/mcp");
        let host = format!("localhost:{}", address.port());
        async move {
            registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .build()
                .expect("MCP smoke client")
                .post(endpoint)
                .header("host", host)
                .bearer_auth(token)
                .header("accept", "application/json, text/event-stream")
                .json(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_my_details","arguments":{}}}))
                .send()
                .await
        }
    });
    let mut registry_entered_rx = registry_entered_rx;
    tokio::select! {
        entered = &mut registry_entered_rx => {
            entered.expect("blocking registry entry signal");
        }
        result = &mut request => {
            let response = result
                .expect("MCP request task finishes")
                .expect("MCP request receives a response");
            let status = response.status();
            let body = response.text().await.expect("MCP response body");
            panic!("MCP request completed before reaching the registry: {status} {body}");
        }
        () = tokio::time::sleep(Duration::from_secs(30)) => {
            panic!("gateway did not reach blocking registry fixture");
        }
    }

    service.signal_terminate();
    service.assert_running_for(Duration::from_millis(300));
    let _ = registry_release_tx.send(());
    registry.await.expect("blocking registry fixture finishes");
    let _ = request.await.expect("MCP request task finishes");
    let output = service.finish();

    assert!(
        output.status.success(),
        "serve status: {}; stdout: {}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let audit = std::fs::read_to_string(scratch.path().join("audit.jsonl")).expect("audit journal");
    let line: serde_json::Value =
        serde_json::from_str(audit.lines().next().expect("audit record")).unwrap();
    assert_eq!(line["posture"], "development");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 operational log");
    assert!(stdout.contains("gateway listening"), "{stdout}");
    assert!(stdout.contains("posture declared"), "{stdout}");
    assert!(
        stdout.contains("platform.posture.mcp-http-resource"),
        "{stdout}"
    );
    assert!(
        stdout.contains("platform.posture.insecure-issuer-http"),
        "{stdout}"
    );
    assert!(stdout.contains("shutting down"), "{stdout}");
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn assembled_bindings_accept_development_responses_only_in_development() {
    use axum::{
        body::{to_bytes, Body},
        http::{HeaderMap, Request, StatusCode},
        routing::{get, post},
        Json, Router,
    };
    use registry_mcp::config::RuntimeConfig;
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
    use registry_platform_testing::{jwks_from_private_jwk, sign_compact_jwt_with_key};
    use serde_json::{json, Value};
    use std::os::unix::fs::PermissionsExt;
    use tower::ServiceExt as _;

    const RESOURCE: &str = "https://gateway.example.test/mcp";
    const ISSUER: &str = "https://issuer.example.test";
    const TRACE: &str = "0123456789abcdef0123456789abcdef";
    const TRACEPARENT: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
    const BREG_PARENT: &str = "00-11111111111111111111111111111111-1234567890abcdef-01";
    const CASEWORK_PARENT: &str = "00-22222222222222222222222222222222-fedcba0987654321-00";

    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let gateway_key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let downstream = Router::new()
        .route(
            "/token",
            post(|| async {
                Json(json!({
                    "access_token":"synthetic-downstream-token",
                    "token_type":"Bearer",
                    "issued_token_type":"urn:ietf:params:oauth:token-type:access_token",
                    "expires_in":300,
                    "scope":"citizen:self"
                }))
            }),
        )
        .route(
            "/v1/registry",
            get(|headers: HeaderMap| async move {
                assert!(headers.get_all("traceparent").iter().eq([BREG_PARENT]));
                assert!(!headers.contains_key("tracestate"));
                (
                StatusCode::NOT_FOUND,
                [
                    ("Registry-Posture", "development"),
                    ("traceparent", TRACEPARENT),
                    ("cache-control", "no-store"),
                    ("content-type", "application/problem+json"),
                ],
                json!({
                    "type":"https://id.registrystack.org/problems/registry-breg/resource/not-found",
                    "title":"Not found", "status":404, "detail":"Not found.",
                    "code":"resource.not-found", "traceId":TRACE
                }).to_string(),
            )
            }),
        )
        .fallback(|headers: HeaderMap| async move {
            assert!(headers.get_all("traceparent").iter().eq([CASEWORK_PARENT]));
            assert!(!headers.contains_key("tracestate"));
            (
                [
                    ("Registry-Posture", "development"),
                    ("traceparent", TRACEPARENT),
                    ("cache-control", "no-store"),
                ],
                Json(json!({"items": [], "status": "complete"})),
            )
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    let token_endpoint = format!("{origin}token");
    let peer = tokio::spawn(async move { axum::serve(listener, downstream).await.unwrap() });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = sign_compact_jwt_with_key(
        &key,
        "at+jwt",
        key.kid.as_deref().unwrap(),
        json!({
            "iss":ISSUER, "sub":"fixture-subject", "aud":RESOURCE, "client_id":"chat-host",
            "scope":"citizen:self", "iat":now, "exp":now + 300,
        }),
    );

    for posture in [Posture::Production, Posture::Development] {
        let root = private_scratch().unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let port = ReservedPort::new();
        let path = support::write_runtime(
            &root_path,
            port.address(),
            ISSUER,
            "https://issuer.example.test/jwks",
            &token_endpoint,
            &origin,
            &gateway_key,
        );
        let jwks = root_path.join("secrets/jwks");
        std::fs::write(
            &jwks,
            serde_json::to_vec(&jwks_from_private_jwk(&key)).unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&jwks, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut runtime: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        runtime["resourceServer"]["resource"] = json!(RESOURCE);
        let main = runtime["resourceServer"]["issuers"]["main"]
            .as_object_mut()
            .unwrap();
        main.insert("audience".to_owned(), json!(RESOURCE));
        main.remove("allowInsecureHttp");
        main.insert(
            "jwksSource".to_owned(),
            json!({
                "type": if posture == Posture::Production { "static" } else { "test-issuer" },
                "documentRef":"secret:file/jwks"
            }),
        );
        runtime["bindings"][0]["provider"]["service"]["reviewBaseUrl"] =
            json!("https://review.example.test/");
        let casework_binding = json!({
            "name":"casework", "tools":["list_my_review_tasks"],
            "provider":{
                "type":"casework", "authority":"delegated-staff-read", "baseUrl":origin,
                "readerPolicy":"assistant-reader", "pageSize":20,
                "authorization":{
                    "exchange":{
                        "tokenEndpoint":token_endpoint, "clientId":"casework-gateway",
                        "privateKeyRef":"secret:file/exchange-key.json", "assertionAudience":ISSUER,
                    },
                    "audience":"urn:example:casework", "scopes":["citizen:self"],
                },
            },
        });
        for (name, parent, expected) in [
            (
                "get_my_details",
                BREG_PARENT,
                Some(if posture == Posture::Production {
                    "unexpected-response"
                } else {
                    "not-found"
                }),
            ),
            (
                "list_my_review_tasks",
                CASEWORK_PARENT,
                (posture == Posture::Production).then_some("casework-response-invalid"),
            ),
        ] {
            let mut runtime = runtime.clone();
            if name == "list_my_review_tasks" {
                runtime["bindings"] = json!([casework_binding]);
                runtime["audit"]["path"] = json!(root_path.join("casework-audit.jsonl"));
            }
            std::fs::write(&path, serde_json::to_vec(&runtime).unwrap()).unwrap();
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
            let response = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header("host", "gateway.example.test")
                        .header("authorization", format!("Bearer {token}"))
                        .header("traceparent", parent)
                        .header("tracestate", "vendor=fixture")
                        .header("accept", "application/json, text/event-stream")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "jsonrpc":"2.0", "id":1, "method":"tools/call",
                                "params":{"name":name, "arguments":{}}
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = to_bytes(response.into_body(), 65_536).await.unwrap();
            let body = std::str::from_utf8(&bytes).unwrap();
            let data = body
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .unwrap_or(body);
            let reply: Value = serde_json::from_str(data).unwrap();
            let result = &reply["result"];
            assert!(result.is_object(), "{posture:?} {name}: {reply}");
            assert_eq!(
                result["isError"].as_bool().unwrap_or(false),
                expected.is_some(),
                "{posture:?} {name}: {reply}"
            );
            assert_eq!(
                result["structuredContent"]["error"]["code"].as_str(),
                expected,
                "{posture:?} {name}: {reply}"
            );
        }
    }
    peer.abort();
}

#[tokio::test]
async fn production_and_development_refusals_preserve_status_and_posture_detail() {
    use axum::{body::to_bytes, body::Body, http::Request, http::StatusCode};
    use registry_mcp::config::RuntimeConfig;
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
    use registry_platform_testing::{jwks_from_private_jwk, sign_compact_jwt_with_key};
    use serde_json::{json, Value};
    use std::os::unix::fs::PermissionsExt;
    use tower::ServiceExt as _;

    const RESOURCE: &str = "https://gateway.example.test/mcp";
    const ISSUER: &str = "https://issuer.example.test";

    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let gateway_key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dev_marked_token = sign_compact_jwt_with_key(
        &key,
        "at+jwt",
        key.kid.as_deref().unwrap(),
        json!({
            "iss": ISSUER,
            "sub": "fixture-subject",
            "aud": RESOURCE,
            "client_id": "chat-host",
            "scope": "citizen:self",
            "iat": now,
            "exp": now + 300,
            registry_platform_oidc::POSTURE_CLAIM: "development",
        }),
    );
    let conflict = sign_compact_jwt_with_key(
        &key,
        "at+jwt",
        key.kid.as_deref().unwrap(),
        json!({
            "iss": ISSUER,
            "sub": "fixture-subject",
            "aud": RESOURCE,
            "client_id": "chat-host",
            "scope": "citizen:self",
            "iat": now,
            "exp": now + 300,
            "registry_actor_kind": "service"
        }),
    );
    let exchanged = sign_compact_jwt_with_key(
        &key,
        "at+jwt",
        key.kid.as_deref().unwrap(),
        json!({
            "iss": ISSUER,
            "sub": "fixture-subject",
            "aud": RESOURCE,
            "client_id": "chat-host",
            "scope": "citizen:self",
            "iat": now,
            "exp": now + 300,
            registry_platform_oidc::ASSERTION_ISSUER_CLAIM: "https://people.example.test",
        }),
    );
    let mcp_call = |host: &str, token: Option<&str>| {
        let mut req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("host", host)
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json");
        if let Some(token) = token {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        req.body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "describe_service", "arguments": {}}
            })
            .to_string(),
        ))
        .unwrap()
    };

    for posture in [Posture::Production, Posture::Development] {
        let root = private_scratch().unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let port = ReservedPort::new();
        let path = support::write_runtime(
            &root_path,
            port.address(),
            ISSUER,
            "https://issuer.example.test/jwks",
            "http://127.0.0.1:1/token",
            "http://127.0.0.1:1/",
            &gateway_key,
        );
        let jwks = root_path.join("secrets/jwks");
        std::fs::write(
            &jwks,
            serde_json::to_vec(&jwks_from_private_jwk(&key)).unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&jwks, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut runtime: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        runtime["resourceServer"]["resource"] = json!(RESOURCE);
        runtime["listener"]["tlsTermination"] = json!("loopback-plaintext");
        let main = runtime["resourceServer"]["issuers"]["main"]
            .as_object_mut()
            .unwrap();
        main.insert("audience".to_owned(), json!(RESOURCE));
        main.insert("clientActorKinds".to_owned(), json!({"chat-host":"human"}));
        main.remove("allowInsecureHttp");
        main.insert(
            "jwksSource".to_owned(),
            json!({
                "type": if posture == Posture::Production { "static" } else { "test-issuer" },
                "documentRef": "secret:file/jwks"
            }),
        );
        runtime["bindings"][0]["provider"]["service"]["reviewBaseUrl"] =
            json!("https://review.example.test/");
        std::fs::write(&path, serde_json::to_vec(&runtime).unwrap()).unwrap();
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

        // 1. Development-marked token: Production answers 401 platform.task-grant.development-assertion;
        //    Development admits it past authentication.
        let dev_resp = app
            .clone()
            .oneshot(mcp_call("gateway.example.test", Some(&dev_marked_token)))
            .await
            .unwrap();
        if posture == Posture::Production {
            assert_eq!(dev_resp.status(), StatusCode::UNAUTHORIZED);
            assert!(dev_resp.headers().contains_key("www-authenticate"));
            let body: Value =
                serde_json::from_slice(&to_bytes(dev_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            assert_eq!(body["code"], "platform.task-grant.development-assertion");
            assert!(
                body.get("failedCheck").is_none(),
                "production refusal must not expose failedCheck: {body}"
            );
        } else {
            assert_eq!(dev_resp.status(), StatusCode::OK);
        }

        // No setting of this service admits a token that names its assertion
        // authority.
        let exchanged_resp = app
            .clone()
            .oneshot(mcp_call("gateway.example.test", Some(&exchanged)))
            .await
            .unwrap();
        assert_eq!(exchanged_resp.status(), StatusCode::UNAUTHORIZED);
        let body: Value =
            serde_json::from_slice(&to_bytes(exchanged_resp.into_body(), 65_536).await.unwrap())
                .unwrap();
        assert_eq!(body["code"], "invalid-token");
        assert_eq!(
            body.get("failedCheck"),
            (posture == Posture::Development)
                .then(|| json!("token-assertion-issuer"))
                .as_ref()
        );

        let response = app
            .clone()
            .oneshot(mcp_call("gateway.example.test", Some(&conflict)))
            .await
            .unwrap();
        let golden: Value = serde_json::from_str(include_str!(
            "../../registry-mcp-edge/tests/golden/refusals.json"
        ))
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(!response.headers().contains_key("www-authenticate"));
        let mut body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 65_536).await.unwrap()).unwrap();
        assert_eq!(
            body.as_object_mut().unwrap().remove("failedCheck"),
            (posture == Posture::Development).then(|| json!("actor-kind"))
        );
        assert_eq!(body, golden["actor-kind-malformed"]["body"]);

        // 2. Wrong Host header: 403 forbidden without WWW-Authenticate, naming failedCheck only in Development.
        let host_resp = app
            .oneshot(mcp_call("evil.example.test", None))
            .await
            .unwrap();
        assert_eq!(host_resp.status(), StatusCode::FORBIDDEN);
        assert!(host_resp.headers().get("www-authenticate").is_none());
        let body: Value =
            serde_json::from_slice(&to_bytes(host_resp.into_body(), 65_536).await.unwrap())
                .unwrap();
        assert_eq!(body["code"], "forbidden");
        if posture == Posture::Production {
            assert!(
                body.get("failedCheck").is_none(),
                "production host refusal must not expose failedCheck: {body}"
            );
        } else {
            assert_eq!(
                body["failedCheck"], "host-origin",
                "development host refusal must name host-origin: {body}"
            );
        }
    }
}

#[test]
fn startup_names_the_remedy_when_the_policy_refuses_the_issuer_or_declared_keys() {
    let binary = PathBuf::from(env!("CARGO_BIN_EXE_registry-mcp"));
    let gateway_key =
        generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("gateway fixture private key");
    for (issuer, jwks_uri, field, endpoint) in [
        (
            "https://169.254.169.254",
            None,
            "resourceServer.issuers.main.discovery",
            "issuer endpoint",
        ),
        (
            "https://login.example.invalid",
            Some("https://169.254.169.254/keys"),
            "resourceServer.issuers.main.jwksSource.uri",
            "configured JWKS endpoint",
        ),
    ] {
        let scratch = private_scratch().expect("serve scratch directory");
        let port = ReservedPort::new();
        let runtime = support::write_runtime(
            scratch.path(),
            port.address(),
            issuer,
            jwks_uri.unwrap_or("https://login.example.invalid/jwks"),
            "http://127.0.0.1:1/token",
            "http://127.0.0.1:1/",
            &gateway_key,
        );
        if jwks_uri.is_none() {
            let text = std::fs::read_to_string(&runtime).expect("runtime reads");
            let mut value: serde_json::Value = serde_json::from_str(&text).expect("runtime JSON");
            value["resourceServer"]["issuers"]["main"]["jwksSource"] =
                serde_json::json!({"type": "discovery"});
            std::fs::write(&runtime, serde_json::to_vec_pretty(&value).unwrap())
                .expect("runtime writes");
        }
        let output = support::ServiceProcess::start(&binary, &runtime).finish();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "MCP startup failed at {field}: {endpoint} refused by the issuer network \
                 policy: cloud metadata addresses are never fetched"
            )),
            "{stderr}"
        );
        assert!(stderr.contains("as the refusal says"), "{stderr}");
        assert!(!stderr.contains("169.254.169.254"), "{stderr}");
        assert!(!stdout.contains("169.254.169.254"), "{stdout}");
    }
}

fn private_scratch() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt as _;

    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)
}
