// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderMap, Request, StatusCode},
    Router,
};
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_config::AccessTokenType;
use registry_platform_httpsec::TraceContext;
use registry_platform_httputil::{client::StaticToken, FetchUrlPolicy};
use registry_platform_oidc::{DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{TestAuthorizationServer, TestClient};
use rmcp::{
    model::{ProtocolVersion, Tool},
    ServerHandler,
};
use serde_json::{json, Value};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::audit::{buffer_text, entries, Buffer};

use crate::{
    handler::GatewayHandler, issuer_entry, router, AccessTokenAlgorithm, AuditOptions,
    EffectCertainty, FixedAuthorizationFactory, GatewayCore, GatewayInfo, Invocation, Provider,
    ProviderAuthorization, ProviderBinding, ProviderFailure, ProviderOutcome, RateLimitOptions,
    ResolvedTool, ResourceServer, ResourceServerIssuerOptions, ResourceServerOptions,
    ServerOptions, TokenBucketOptions, ToolAuditLog, VerifiedCaller,
};

struct UnusedProvider;

#[async_trait]
impl Provider for UnusedProvider {
    fn resolve_tool(&self, name: &str) -> Option<ResolvedTool> {
        (name == "unused")
            .then(|| ResolvedTool::new("unused", "test", "unused", "v1").expect("identity"))
    }

    async fn list_tools(
        &self,
        _: &VerifiedCaller,
        _: ProviderAuthorization,
        _: Option<&TraceContext>,
    ) -> Result<Vec<Tool>, ProviderFailure> {
        Ok(Vec::new())
    }

    async fn invoke(
        &self,
        _: &VerifiedCaller,
        _: ProviderAuthorization,
        _: Invocation<'_>,
    ) -> ProviderOutcome {
        ProviderOutcome::failure(ProviderFailure::new(
            "unused",
            "Unused.",
            EffectCertainty::NoEffect,
        ))
    }
}

fn gateway_core() -> Arc<GatewayCore> {
    let token = StaticToken::new("test-only-static-token").expect("token");
    let binding = ProviderBinding::new(
        Arc::new(UnusedProvider),
        Arc::new(FixedAuthorizationFactory::new(Arc::new(token))),
        ["unused".to_owned()],
    )
    .expect("binding");
    let audit = ToolAuditLog::new(AuditWriter::from_line_sink(
        Box::new(io::sink()),
        registry_platform_config::Posture::Production,
    ));
    Arc::new(
        GatewayCore::new(
            [binding],
            audit,
            AuditOptions::new("registry-test-mcp.tool-call/v1", "test_mcp.tool_call")
                .expect("audit"),
            GatewayInfo::new("test-mcp", "Test", "Test").expect("info"),
        )
        .expect("core"),
    )
}

async fn application_with(
    resource: &str,
    gateway: Arc<GatewayCore>,
) -> (Router, TestAuthorizationServer) {
    let authorization = TestAuthorizationServer::builder()
        .client(TestClient::new("chat-host"))
        .start()
        .await;
    let options = ResourceServerOptions {
        resource: resource.to_owned(),
        issuers: vec![ResourceServerIssuerOptions {
            id: "main".to_owned(),
            issuer: authorization.issuer(),
            audience: resource.to_owned(),
            allow_insecure_http: false,
            access_token_type: AccessTokenType::AtJwt,
            algorithms: vec![AccessTokenAlgorithm::EdDSA],
            allowed_clients: vec!["chat-host".to_owned()],
            scope_claim: "scope".to_owned(),
            maximum_token_lifetime: Duration::from_secs(300),
            declared_kinds: DeclaredKinds::None,
        }],
        required_scopes: vec!["test:read".to_owned()],
        resource_name: "Test".to_owned(),
        principal_audit_namespace: "test-principal-v1".to_owned(),
        client_audit_namespace: "test-client-v1".to_owned(),
    };
    let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        authorization.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let profile =
        AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32])).expect("profile");
    let resource_server = ResourceServer::new_with_posture(
        &options,
        vec![issuer_entry(&options.issuers[0], fetcher)],
        profile.key_hasher(),
        RateLimitOptions {
            per_principal: TokenBucketOptions {
                requests_per_minute: 20,
                burst: 20,
            },
            per_client: TokenBucketOptions {
                requests_per_minute: 20,
                burst: 20,
            },
        },
        registry_platform_config::Posture::Development,
    )
    .expect("resource server");
    let app = router(
        gateway,
        Arc::new(resource_server),
        &ServerOptions {
            resource: Url::parse(&options.resource).expect("resource URL"),
            maximum_request_bytes: 4096,
            hsts: false,
            posture: registry_platform_config::PostureReport::new(
                registry_platform_config::DeclaredPosture {
                    posture: registry_platform_config::Posture::Development,
                    source: registry_platform_config::PostureSource::Flag,
                },
            ),
        },
    );
    (app, authorization)
}

async fn application(resource: &str) -> Router {
    application_with(resource, gateway_core()).await.0
}

#[test]
fn initialization_pins_the_locked_sdk_protocol_version() {
    let initialization = GatewayHandler::new(gateway_core()).get_info();

    assert_eq!(
        initialization.protocol_version,
        ProtocolVersion::V_2026_07_28
    );
}

async fn status(app: &Router, uri: &str, host: Option<&str>) -> StatusCode {
    let mut request =
        Request::post(uri).header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(host) = host {
        request = request.header(header::HOST, host);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn the_resource_host_is_admitted_with_or_without_its_default_port() {
    let app = application("https://gateway.example.test/mcp").await;
    for host in [
        "gateway.example.test",
        "gateway.example.test:443",
        "Gateway.Example.Test",
    ] {
        assert_ne!(
            status(&app, "/mcp", Some(host)).await,
            StatusCode::FORBIDDEN,
            "{host}"
        );
    }
    for host in [
        "gateway.example.test:80",
        "gateway.example.test:8443",
        "attacker.example.test",
        "user@gateway.example.test",
        "",
    ] {
        assert_eq!(
            status(&app, "/mcp", Some(host)).await,
            StatusCode::FORBIDDEN,
            "{host}"
        );
    }
}

#[tokio::test]
async fn an_explicit_resource_port_must_be_named() {
    let app = application("http://127.0.0.1:8095/mcp").await;
    assert_ne!(
        status(&app, "/mcp", Some("127.0.0.1:8095")).await,
        StatusCode::FORBIDDEN
    );
    for host in ["127.0.0.1", "127.0.0.1:80", "localhost:8095"] {
        assert_eq!(
            status(&app, "/mcp", Some(host)).await,
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn an_ipv6_resource_allows_its_bracketed_host() {
    let app = application("https://[::1]:8443/mcp").await;
    assert_ne!(
        status(&app, "/mcp", Some("[::1]:8443")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&app, "/mcp", Some("[::1]")).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn an_http2_authority_stands_in_for_a_missing_host() {
    let app = application("https://gateway.example.test/mcp").await;
    assert_ne!(
        status(&app, "https://gateway.example.test/mcp", None).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(&app, "https://attacker.example.test/mcp", None).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(status(&app, "/mcp", None).await, StatusCode::FORBIDDEN);
}

struct ScriptedProvider {
    outcomes: Mutex<VecDeque<ProviderOutcome>>,
    forwarded: Mutex<Vec<HeaderMap>>,
}

impl ScriptedProvider {
    fn record_forwarding(&self, trace: Option<&TraceContext>) {
        let mut headers = HeaderMap::new();
        if let Some(trace) = trace {
            trace.apply(&mut headers);
        }
        self.forwarded
            .lock()
            .expect("forwarded headers")
            .push(headers);
    }

    fn assert_forwarded(&self, expected: Option<&str>) {
        let mut headers = HeaderMap::new();
        if let Some(parent) = expected {
            headers.insert("traceparent", parent.parse().expect("valid header"));
        }
        let mut forwarded = self.forwarded.lock().expect("forwarded headers");
        assert_eq!(forwarded.as_slice(), &[headers]);
        forwarded.clear();
    }
}

#[async_trait]
impl Provider for ScriptedProvider {
    fn resolve_tool(&self, name: &str) -> Option<ResolvedTool> {
        (name == "scripted")
            .then(|| ResolvedTool::new("scripted", "test", "scripted", "v1").expect("identity"))
    }

    async fn list_tools(
        &self,
        _: &VerifiedCaller,
        _: ProviderAuthorization,
        trace: Option<&TraceContext>,
    ) -> Result<Vec<Tool>, ProviderFailure> {
        self.record_forwarding(trace);
        Ok(Vec::new())
    }

    async fn invoke(
        &self,
        _: &VerifiedCaller,
        _: ProviderAuthorization,
        invocation: Invocation<'_>,
    ) -> ProviderOutcome {
        assert!(!invocation.request_id.is_nil());
        assert_eq!(
            invocation.arguments,
            json!({"input": "private-tool-value"}).as_object()
        );
        self.record_forwarding(invocation.trace);
        self.outcomes
            .lock()
            .expect("outcomes lock")
            .pop_front()
            .unwrap_or_else(|| {
                ProviderOutcome::success(json!({"status": "ok"}), EffectCertainty::NoEffect)
            })
    }
}

async fn post_tool_request(
    app: &Router,
    token: &str,
    method: &str,
    params: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Value) {
    let mut request = Request::post("/mcp")
        .header(header::HOST, "gateway.example.test")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in extra_headers {
        request = request.header(*name, *value);
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let response = app
        .clone()
        .oneshot(
            request
                .body(Body::from(serde_json::to_vec(&body).expect("body")))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body");
    let json = serde_json::from_slice(&bytes).expect("JSON-RPC response");
    (status, headers, json)
}

#[tokio::test]
async fn http_tool_audit_records_only_validated_inbound_trace_id_per_request() {
    const OK_TRACE: &str = "0123456789abcdef0123456789abcdef";
    const REFUSED_TRACE: &str = "11111111111111111111111111111111";
    const UNFINISHED_TRACE: &str = "22222222222222222222222222222222";
    const FOLLOWUP_TRACE: &str = "33333333333333333333333333333333";
    const UNKNOWN_TOOL_TRACE: &str = "44444444444444444444444444444444";
    const SPAN: &str = "deadbeefcafebabe";
    const RESOURCE: &str = "https://gateway.example.test/mcp";

    let outcomes = VecDeque::from([
        ProviderOutcome::success(json!({"status": "ok"}), EffectCertainty::NoEffect),
        ProviderOutcome::failure(
            ProviderFailure::new(
                "scripted-refused",
                "Scripted refusal.",
                EffectCertainty::NoEffect,
            )
            .with_trace_id("downstream-trace-9"),
        ),
        ProviderOutcome::failure(ProviderFailure::new(
            "scripted-unavailable",
            "Scripted effect unknown.",
            EffectCertainty::Unknown,
        )),
    ]);
    let buffer = Buffer::default();
    let audit = ToolAuditLog::new(AuditWriter::from_line_sink(
        Box::new(buffer.clone()),
        registry_platform_config::Posture::Production,
    ));
    let token_provider = StaticToken::new("test-only-static-token").expect("token");
    let provider = Arc::new(ScriptedProvider {
        outcomes: Mutex::new(outcomes),
        forwarded: Mutex::default(),
    });
    let binding = ProviderBinding::new(
        provider.clone(),
        Arc::new(FixedAuthorizationFactory::new(Arc::new(token_provider))),
        ["scripted".to_owned()],
    )
    .expect("binding");
    let gateway = Arc::new(
        GatewayCore::new(
            [binding],
            audit,
            AuditOptions::new("registry-test-mcp.tool-call/v1", "test_mcp.tool_call")
                .expect("audit"),
            GatewayInfo::new("test-mcp", "Test", "Test").expect("info"),
        )
        .expect("core"),
    );

    let (app, authorization) = application_with(RESOURCE, gateway).await;
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("timestamp");
    let token = authorization.issue_access_token(
        "chat-host",
        "citizen-a",
        RESOURCE,
        "test:read",
        now + 300,
    );

    let ok_header = format!("00-{OK_TRACE}-{SPAN}-01");
    let refused_header = format!("00-{REFUSED_TRACE}-{SPAN}-01");
    let unfinished_header = format!("00-{UNFINISHED_TRACE}-{SPAN}-01");
    let followup_header = format!("00-{FOLLOWUP_TRACE}-feedfacecafef00d-00");
    let unknown_header = format!("00-{UNKNOWN_TOOL_TRACE}-{SPAN}-01");

    struct TraceCase<'a> {
        headers: &'a [(&'a str, &'a str)],
        outcome: &'a str,
        reason: Option<&'a str>,
        trace_id: Option<&'a str>,
    }

    let cases = [
        TraceCase {
            headers: &[
                ("traceparent", &ok_header),
                ("tracestate", "vendor=secret-state"),
            ],
            outcome: "ok",
            reason: None,
            trace_id: Some(OK_TRACE),
        },
        TraceCase {
            headers: &[("traceparent", &refused_header)],
            outcome: "refused",
            reason: Some("scripted-refused"),
            trace_id: Some(REFUSED_TRACE),
        },
        TraceCase {
            headers: &[("traceparent", &unfinished_header)],
            outcome: "unfinished",
            reason: Some("scripted-unavailable"),
            trace_id: Some(UNFINISHED_TRACE),
        },
        TraceCase {
            headers: &[],
            outcome: "ok",
            reason: None,
            trace_id: None,
        },
        TraceCase {
            headers: &[(
                "traceparent",
                "00-0123456789ABCDEF0123456789ABCDEF-89abcdef01234567-01",
            )],
            outcome: "ok",
            reason: None,
            trace_id: None,
        },
        TraceCase {
            headers: &[(
                "traceparent",
                "00-00000000000000000000000000000000-89abcdef01234567-01",
            )],
            outcome: "ok",
            reason: None,
            trace_id: None,
        },
        TraceCase {
            headers: &[
                ("traceparent", &ok_header),
                ("traceparent", &followup_header),
            ],
            outcome: "ok",
            reason: None,
            trace_id: None,
        },
        TraceCase {
            headers: &[("traceparent", &followup_header)],
            outcome: "ok",
            reason: None,
            trace_id: Some(FOLLOWUP_TRACE),
        },
        TraceCase {
            headers: &[],
            outcome: "ok",
            reason: None,
            trace_id: None,
        },
    ];

    for (index, case) in cases.iter().enumerate() {
        let (status, headers, payload) =
            post_tool_request(&app, &token, "tools/list", json!({}), case.headers).await;
        assert_eq!(status, StatusCode::OK, "list case {index}");
        assert_eq!(payload["result"]["tools"], json!([]), "list case {index}");
        assert!(!headers.contains_key("traceparent"));
        assert!(!headers.contains_key("tracestate"));
        provider.assert_forwarded(case.trace_id.map(|_| case.headers[0].1));
    }

    for (index, case) in cases.iter().enumerate() {
        let (status, response_headers, payload) = post_tool_request(
            &app,
            &token,
            "tools/call",
            json!({"name": "scripted", "arguments": {"input": "private-tool-value"}}),
            case.headers,
        )
        .await;
        provider.assert_forwarded(case.trace_id.map(|_| case.headers[0].1));
        assert_eq!(status, StatusCode::OK, "case {index}");
        assert!(
            response_headers.get("traceparent").is_none(),
            "case {index}"
        );
        assert!(response_headers.get("tracestate").is_none(), "case {index}");
        if case.outcome == "ok" {
            assert_eq!(
                payload["result"]["structuredContent"],
                json!({"status": "ok"})
            );
        }
        if index == 1 {
            assert_eq!(
                payload["result"]["structuredContent"]["error"]["code"],
                "scripted-refused"
            );
            assert_eq!(
                payload["result"]["structuredContent"]["error"]["traceId"],
                "downstream-trace-9"
            );
        }
    }

    let (unknown_status, unknown_headers, unknown_payload) = post_tool_request(
        &app,
        &token,
        "tools/call",
        json!({"name": "not-configured", "arguments": {}}),
        &[("traceparent", &unknown_header)],
    )
    .await;
    assert_eq!(unknown_status, StatusCode::OK);
    assert!(unknown_headers.get("traceparent").is_none());
    assert!(unknown_payload.get("error").is_some());

    let audit_entries = entries(&buffer);
    assert_eq!(audit_entries.len(), cases.len() * 2);

    for (index, case) in cases.iter().enumerate() {
        let request = &audit_entries[index * 2];
        let response = &audit_entries[index * 2 + 1];
        assert_eq!(request["phase"], "request", "case {index}");
        assert_eq!(response["phase"], "response", "case {index}");
        assert_eq!(
            request["correlation"], response["correlation"],
            "case {index}"
        );
        let correlation = request["correlation"].as_str().expect("correlation string");
        assert!(Uuid::parse_str(correlation).is_ok(), "case {index}");
        assert_eq!(response["record"]["outcome"], case.outcome, "case {index}");
        assert_eq!(
            response["record"].get("reason").and_then(Value::as_str),
            case.reason,
            "case {index}"
        );
        for half in [request, response] {
            let record = half["record"].as_object().expect("record object");
            assert_eq!(
                record.get("traceId").and_then(Value::as_str),
                case.trace_id,
                "case {index}"
            );
            if case.trace_id.is_none() {
                assert!(!record.contains_key("traceId"), "case {index}");
            }
            assert!(record.keys().all(|key| matches!(
                key.as_str(),
                "event"
                    | "tool"
                    | "principalPseudonym"
                    | "clientPseudonym"
                    | "traceId"
                    | "outcome"
                    | "reason"
            )));
        }
    }

    let text = buffer_text(&buffer);
    for forbidden in [
        SPAN,
        "feedfacecafef00d",
        "vendor=secret-state",
        "private-tool-value",
        "00-0123456789abcdef",
        UNKNOWN_TOOL_TRACE,
        "downstream-trace-9",
    ] {
        assert!(
            !text.contains(forbidden),
            "unexpected audit text: {forbidden}"
        );
    }
}
