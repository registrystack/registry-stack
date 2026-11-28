// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, uri::Authority, HeaderMap, HeaderValue, StatusCode, Uri},
    middleware::{from_fn_with_state, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use registry_platform_authcommon::{record_refusal, FailedCheck, RefusalNote, RefusalRecorder};
use registry_platform_httpsec::{
    refusal_detail::name_failed_check, request_body_limit, security_headers, CspBuilder, Problem,
};
use rmcp::transport::streamable_http_server::{
    session::never::NeverSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use serde_json::json;
use url::Url;

use crate::{handler::GatewayHandler, inbound::require_caller, GatewayCore, ResourceServer};

pub const MCP_PATH: &str = "/mcp";
pub const METADATA_PREFIX: &str = "/.well-known/oauth-protected-resource";

#[derive(Clone, Debug)]
pub struct ServerOptions {
    pub resource: Url,
    pub maximum_request_bytes: usize,
    pub hsts: bool,
    pub posture: registry_platform_config::PostureReport,
}

fn allowed_hosts(resource: &Url) -> Vec<String> {
    let Some(host) = resource.host_str() else {
        return Vec::new();
    };
    let mut hosts = vec![host.to_owned()];
    if let Some(port) = resource.port() {
        hosts.push(format!("{host}:{port}"));
    }
    hosts
}

#[derive(Debug)]
struct ResourceAuthority {
    host: String,
    port: u16,
    default_port: u16,
}

impl ResourceAuthority {
    fn of(resource: &Url) -> Option<Self> {
        let default_port = match resource.scheme() {
            "https" => 443,
            "http" => 80,
            _ => return None,
        };
        Some(Self {
            host: resource.host_str()?.to_owned(),
            port: resource.port().unwrap_or(default_port),
            default_port,
        })
    }

    fn admits(&self, uri: &Uri, headers: &HeaderMap) -> bool {
        let authority = match headers.get(header::HOST) {
            Some(value) => match value.to_str().map(Authority::try_from) {
                Ok(Ok(authority)) => authority,
                _ => return false,
            },
            None => match uri.authority() {
                Some(authority) => authority.clone(),
                None => return false,
            },
        };
        !authority.as_str().contains('@')
            && authority.host().eq_ignore_ascii_case(&self.host)
            && authority.port_u16().unwrap_or(self.default_port) == self.port
    }
}

/// The host and origin check, with the recorder that counts its refusals.
struct HostGate {
    authority: Option<ResourceAuthority>,
    refusals: Arc<RefusalRecorder>,
}

async fn require_resource_host(
    State(gate): State<Arc<HostGate>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let admitted = gate
        .authority
        .as_ref()
        .is_some_and(|authority| authority.admits(request.uri(), request.headers()));
    if !admitted || request.headers().contains_key(header::ORIGIN) {
        let note = RefusalNote::new(FailedCheck::HostOrigin);
        record_refusal!(gate.refusals, note);
        let mut response = forbidden();
        response.extensions_mut().insert(note);
        return response;
    }
    next.run(request).await
}

pub fn router(
    gateway: Arc<GatewayCore>,
    resource_server: Arc<ResourceServer>,
    options: &ServerOptions,
) -> Router {
    let handler_gateway = Arc::clone(&gateway);
    let mcp = StreamableHttpService::new(
        move || Ok(GatewayHandler::new(Arc::clone(&handler_gateway))),
        Arc::new(NeverSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_allowed_hosts(allowed_hosts(&options.resource))
            .enforce_origin_validation()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_sse_keep_alive(None)
            .with_max_request_body_bytes(options.maximum_request_bytes),
    );
    let protected = Router::new()
        .route_service(MCP_PATH, mcp)
        .layer(from_fn_with_state(
            Arc::clone(&resource_server),
            require_caller,
        ))
        .layer(from_fn_with_state(
            Arc::new(HostGate {
                authority: ResourceAuthority::of(&options.resource),
                refusals: Arc::clone(resource_server.refusal_recorder()),
            }),
            require_resource_host,
        ));
    let metadata_path = format!("{METADATA_PREFIX}{MCP_PATH}");
    let public = Router::new()
        .route("/health", get(health))
        .route(
            "/ready",
            get(ready).with_state((gateway, options.posture.clone())),
        )
        .route(METADATA_PREFIX, get(metadata))
        .route(&metadata_path, get(metadata))
        .with_state(resource_server);
    let headers = security_headers(CspBuilder::restrictive(), options.posture.posture());
    let headers = if options.hsts {
        headers
    } else {
        headers.without_hsts()
    };
    public
        .merge(protected)
        .fallback(not_found)
        .layer(name_failed_check(options.posture.posture()))
        .layer(request_body_limit(options.maximum_request_bytes))
        .layer(headers)
}

async fn health() -> Response {
    no_store((StatusCode::OK, Json(json!({"status": "alive"}))).into_response())
}

async fn ready(
    State((gateway, posture)): State<(Arc<GatewayCore>, registry_platform_config::PostureReport)>,
) -> Response {
    let (status, body) = if gateway.ready().await {
        let mut body = posture.ready_member();
        body.insert("status".to_owned(), json!("ready"));
        (StatusCode::OK, serde_json::Value::Object(body))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"status": "not-ready"}),
        )
    };
    no_store((status, Json(body)).into_response())
}

async fn metadata(State(server): State<Arc<ResourceServer>>) -> Response {
    Json(server.metadata().clone()).into_response()
}

fn forbidden() -> Response {
    problem(
        crate::inbound::refusal_status_for_check(FailedCheck::HostOrigin),
        "forbidden",
        "The request's host or origin is not accepted.",
    )
}

async fn not_found() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "not-found",
        "The gateway serves no such route.",
    )
}

pub(crate) fn problem(status: StatusCode, code: &'static str, detail: &'static str) -> Response {
    no_store(
        Problem::new(
            "about:blank",
            status.canonical_reason().unwrap_or_default(),
            status,
        )
        .detail(detail)
        .with_extra("code", json!(code))
        .into_response(),
    )
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
