// SPDX-License-Identifier: Apache-2.0
//! One-exchange bounded HTTP operations against Registry Discovery.

use crate::PeerPolicy;
use std::time::Duration;

use registry_discovery::query::{service_matches_filters, validate_service_filters};
use registry_discovery::{
    valid_digest, valid_uri_identifier, validate_service, EvidenceTypeResolveRequest,
    EvidenceTypeResolveResponse, ServiceFilters, ServiceKind, ServiceSearchResponse,
    MAXIMUM_EVIDENCE_TYPES_PER_ALTERNATIVE, MAXIMUM_QUERY_BYTES, MAXIMUM_RESULT_ALTERNATIVES,
    MAXIMUM_RESULT_RECORDS,
};
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_httpsec::{response_trace_id, TraceContext, TraceId};
use registry_platform_httputil::client::{
    build_client, read_failure_kind, send_failure_kind, OutboundOptions, ServiceBaseUrl,
};
use registry_platform_httputil::{read_bounded, validate_response_headers, ResponseHeaderError};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::wire::{EvidenceTypeResolveWire, Named, ServiceSearchWire};
use crate::{DiscoveryClientError, DiscoveryProblem};

const JSON: &str = "application/json";
const PROBLEM_JSON: &str = "application/problem+json";
const MAXIMUM_PROBLEM_BYTES: u64 = 4 * 1024;
const MAXIMUM_REQUEST_BYTES: usize = 64 * 1024;
const DEFAULT_MAXIMUM_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EvidenceServiceQuery {
    pub evidence_type_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jurisdiction: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conforms_to: Vec<String>,
}

impl EvidenceServiceQuery {
    #[must_use]
    pub fn new(evidence_type_id: impl Into<String>) -> Self {
        Self {
            evidence_type_id: evidence_type_id.into(),
            jurisdiction: None,
            service_ids: Vec::new(),
            conforms_to: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_jurisdiction(mut self, jurisdiction: impl Into<String>) -> Self {
        self.jurisdiction = Some(jurisdiction.into());
        self
    }

    #[must_use]
    pub fn with_service_id(mut self, service_id: impl Into<String>) -> Self {
        self.service_ids.push(service_id.into());
        self
    }

    #[must_use]
    pub fn with_conformance(mut self, profile: impl Into<String>) -> Self {
        self.conforms_to.push(profile.into());
        self
    }

    fn filters(self) -> ServiceFilters {
        ServiceFilters {
            service_id: self.service_ids,
            service_kind: vec![ServiceKind::Evidence],
            jurisdiction: self.jurisdiction.into_iter().collect(),
            conforms_to: self.conforms_to,
            evidence_type: vec![self.evidence_type_id],
            ..ServiceFilters::default()
        }
    }
}

pub struct DiscoveryClientConfig {
    pub(crate) peer_policy: PeerPolicy,
    base_url: url::Url,
    attempt_timeout: Duration,
    connect_timeout: Duration,
    maximum_response_bytes: u64,
    trusted_root_certificates: Option<Zeroizing<Vec<u8>>>,
}

impl DiscoveryClientConfig {
    pub fn new_without_peer_policy(base_url: url::Url) -> Self {
        Self::new(base_url, PeerPolicy::RefuseDevelopmentPeer)
    }

    #[must_use]
    pub fn new(base_url: url::Url, peer_policy: PeerPolicy) -> Self {
        Self {
            peer_policy,
            base_url,
            attempt_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            maximum_response_bytes: DEFAULT_MAXIMUM_RESPONSE_BYTES,
            trusted_root_certificates: None,
        }
    }

    /// Set the timeout for one Discovery HTTP exchange.
    #[must_use]
    pub fn with_attempt_timeout(mut self, timeout: Duration) -> Self {
        self.attempt_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the response-body ceiling for every exchange.
    #[must_use]
    pub fn with_maximum_response_bytes(mut self, maximum: u64) -> Self {
        self.maximum_response_bytes = maximum;
        self
    }

    #[must_use]
    pub fn with_trusted_root_certificates(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.trusted_root_certificates = Some(Zeroizing::new(pem.into()));
        self
    }
}

impl std::fmt::Debug for DiscoveryClientConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DiscoveryClientConfig")
            .field("base_url", &"<configured Discovery URL>")
            .field("attempt_timeout", &self.attempt_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("maximum_response_bytes", &self.maximum_response_bytes)
            .field(
                "has_trusted_root_certificates",
                &self.trusted_root_certificates.is_some(),
            )
            .finish()
    }
}

#[derive(Clone)]
pub struct DiscoveryClient {
    trace: Option<TraceContext>,
    peer_policy: PeerPolicy,
    base_url: ServiceBaseUrl,
    http: reqwest::Client,
    maximum_response_bytes: u64,
}

impl DiscoveryClient {
    /// Scope search and resolution calls to one inbound request.
    /// Forward only the validated `traceparent`. Pass `None` to clear the context.
    /// The original client is unchanged.
    #[must_use]
    pub fn with_trace_context(&self, trace: Option<&TraceContext>) -> Self {
        Self {
            trace: trace.cloned(),
            ..self.clone()
        }
    }

    pub fn new(config: DiscoveryClientConfig) -> Result<Self, DiscoveryClientError> {
        if config.attempt_timeout.is_zero()
            || config.connect_timeout.is_zero()
            || config.maximum_response_bytes == 0
            || config.maximum_response_bytes > 16 * 1024 * 1024
        {
            return Err(DiscoveryClientError::Configuration);
        }
        let base_url = ServiceBaseUrl::new(config.base_url)
            .map_err(|_| DiscoveryClientError::Configuration)?;
        let http = build_client(OutboundOptions {
            request_timeout: config.attempt_timeout,
            connect_timeout: config.connect_timeout,
            user_agent: Some("registry-discovery-client"),
            trusted_root_certificates: config
                .trusted_root_certificates
                .as_deref()
                .map(Vec::as_slice),
        })
        .map_err(|_| DiscoveryClientError::Configuration)?;
        Ok(Self {
            trace: None,
            peer_policy: config.peer_policy,
            base_url,
            http,
            maximum_response_bytes: config.maximum_response_bytes,
        })
    }

    pub async fn resolve_evidence_types(
        &self,
        request: EvidenceTypeResolveRequest,
    ) -> Result<EvidenceTypeResolveResponse, DiscoveryClientError> {
        validate_resolve_request(&request)?;
        let response: EvidenceTypeResolveResponse = self
            .exchange::<EvidenceTypeResolveWire, _>(
                Method::POST,
                "v1/evidence-types/resolve",
                None,
                Some(&request),
            )
            .await?
            .into();
        validate_resolve_response(&request, &response)?;
        Ok(response)
    }

    pub async fn search_services(
        &self,
        filters: ServiceFilters,
    ) -> Result<ServiceSearchResponse, DiscoveryClientError> {
        validate_service_filters(&filters).map_err(|_| DiscoveryClientError::Query)?;
        let query = service_query(&filters)?;
        let response: ServiceSearchResponse = self
            .exchange::<ServiceSearchWire, _>(
                Method::GET,
                "v1/services",
                Some(&query),
                Option::<&()>::None,
            )
            .await?
            .into();
        validate_search_response(&filters, &response)?;
        Ok(response)
    }

    /// Search one Evidence Type without constructing the cross-product filter
    /// vectors manually. This still performs exactly one Discovery exchange.
    pub async fn search_evidence_services(
        &self,
        query: EvidenceServiceQuery,
    ) -> Result<ServiceSearchResponse, DiscoveryClientError> {
        self.search_services(query.filters()).await
    }

    async fn exchange<T, B>(
        &self,
        method: Method,
        path: &str,
        query: Option<&str>,
        body: Option<&B>,
    ) -> Result<T, DiscoveryClientError>
    where
        T: DeserializeOwned,
        B: Serialize + ?Sized,
    {
        let mut url = self
            .base_url
            .join(path)
            .map_err(|_| DiscoveryClientError::Configuration)?;
        if let Some(query) = query {
            url.set_query((!query.is_empty()).then_some(query));
        }
        let mut request = self.http.request(method, url).header(ACCEPT, JSON);
        if let Some(body) = body {
            let bytes = serde_json::to_vec(body).map_err(|_| DiscoveryClientError::Query)?;
            if bytes.len() > MAXIMUM_REQUEST_BYTES {
                return Err(DiscoveryClientError::Query);
            }
            request = request.header(CONTENT_TYPE, JSON).body(bytes);
        }
        if let Some(trace) = &self.trace {
            let mut headers = reqwest::header::HeaderMap::new();
            trace.apply(&mut headers);
            request = request.headers(headers);
        }
        let response = request
            .send()
            .await
            .map_err(|error| DiscoveryClientError::transport(send_failure_kind(&error)))?;
        validate_response_headers(response.headers(), self.peer_policy).map_err(
            |error| match error {
                ResponseHeaderError::DevelopmentPeer => DiscoveryClientError::DevelopmentPeer,
                _ => DiscoveryClientError::Protocol,
            },
        )?;
        let status = response.status();
        if status.is_success() && status != StatusCode::OK {
            return Err(DiscoveryClientError::Protocol);
        }
        let content_type = response_content_type(response.headers());
        let response_trace = if status.is_success() {
            None
        } else {
            response_trace_id(response.headers()).ok()
        };
        let maximum = if status.is_success() {
            self.maximum_response_bytes
        } else {
            MAXIMUM_PROBLEM_BYTES
        };
        let bytes = read_bounded(response, maximum)
            .await
            .map_err(|error| DiscoveryClientError::transport(read_failure_kind(&error)))?;
        if status.is_success() {
            if !content_type
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(JSON))
            {
                return Err(DiscoveryClientError::Protocol);
            }
            strict_decode(&bytes)
        } else {
            if !content_type
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(PROBLEM_JSON))
            {
                return Err(DiscoveryClientError::Protocol);
            }
            Err(problem_from_response(status, &bytes, response_trace)?)
        }
    }
}

fn response_content_type(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let value = match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().ok()?,
        _ => return None,
    };
    let mut parts = value.split(';');
    let essence = parts.next()?.trim_ascii();
    let (kind, subtype) = essence.split_once('/')?;
    if subtype.contains('/') || !media_token(kind) || !media_token(subtype) {
        return None;
    }
    let mut parameter_names = Vec::new();
    for parameter in parts {
        let (name, parameter_value) = parameter.trim_ascii().split_once('=')?;
        let name = name.trim_ascii();
        let parameter_value = parameter_value.trim_ascii();
        if !media_token(name)
            || !(media_token(parameter_value) || quoted_media_parameter(parameter_value))
            || parameter_names
                .iter()
                .any(|seen: &&str| seen.eq_ignore_ascii_case(name))
        {
            return None;
        }
        parameter_names.push(name);
    }
    Some(essence.to_owned())
}

fn media_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn quoted_media_parameter(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes.first() != Some(&b'"') || bytes.last() != Some(&b'"') {
        return false;
    }
    let mut escaped = false;
    for byte in &bytes[1..bytes.len() - 1] {
        if escaped {
            if byte.is_ascii_control() {
                return false;
            }
            escaped = false;
        } else if *byte == b'\\' {
            escaped = true;
        } else if *byte == b'"' || byte.is_ascii_control() {
            return false;
        }
    }
    !escaped
}

fn strict_decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, DiscoveryClientError> {
    let value = parse_json_strict(bytes).map_err(|_| DiscoveryClientError::Protocol)?;
    serde_json::from_value::<Named<T>>(value)
        .map(|Named(decoded)| decoded)
        .map_err(|_| DiscoveryClientError::Protocol)
}

#[derive(Deserialize)]
struct ProblemBody {
    #[serde(rename = "type")]
    type_uri: String,
    status: u16,
    #[serde(rename = "title")]
    _title: String,
    #[serde(flatten)]
    additional: serde_json::Map<String, serde_json::Value>,
}

fn problem_from_response(
    status: StatusCode,
    bytes: &[u8],
    response_trace: Option<TraceId>,
) -> Result<DiscoveryClientError, DiscoveryClientError> {
    let body: ProblemBody = strict_decode(bytes)?;
    if body.status != status.as_u16() {
        return Err(DiscoveryClientError::Protocol);
    }
    // Retain a trace only when the header and body agree. Correlation is
    // optional in the native client, including for legacy Problem documents.
    let trace_id = response_trace.filter(|trace| {
        body.additional
            .get("traceId")
            .and_then(serde_json::Value::as_str)
            == Some(trace.as_str())
    });
    // Classification reads the type, status and code only; `title` and
    // `detail` are prose a compatible server may reword.
    let problem = match body.type_uri.as_str() {
        "https://id.registrystack.org/problems/registry-discovery/invalid-request"
            if status == StatusCode::BAD_REQUEST =>
        {
            DiscoveryProblem::InvalidRequest
        }
        "https://id.registrystack.org/problems/registry-discovery/not-found"
            if status == StatusCode::NOT_FOUND =>
        {
            DiscoveryProblem::NotFound
        }
        "https://id.registrystack.org/problems/registry-discovery/result-bound-exceeded"
            if status == StatusCode::UNPROCESSABLE_ENTITY =>
        {
            DiscoveryProblem::ResultBoundExceeded
        }
        "https://id.registrystack.org/problems/registry-discovery/unavailable"
            if status == StatusCode::SERVICE_UNAVAILABLE =>
        {
            DiscoveryProblem::Unavailable
        }
        _ if known_problem_type(&body.type_uri) => return Err(DiscoveryClientError::Protocol),
        _ if valid_unrecognized_problem(&body, status) => {
            let code = match body.additional.get("code") {
                None => None,
                Some(serde_json::Value::String(code)) if valid_supplied_code(code) => {
                    Some(code.clone())
                }
                Some(_) => return Err(DiscoveryClientError::Protocol),
            };
            return Ok(DiscoveryClientError::UnrecognizedProblem {
                status: status.as_u16(),
                problem_type: body.type_uri,
                code,
                trace_id,
            });
        }
        _ => return Err(DiscoveryClientError::Protocol),
    };
    match body.additional.get("code") {
        // Legacy documents carry no `code`.
        None => {}
        Some(serde_json::Value::String(code)) if code == problem.code() => {}
        // A later release may add a more specific code under a known type: keep
        // the type and code rather than claim a protocol failure. A code that
        // names another known problem contradicts the type.
        Some(serde_json::Value::String(code))
            if valid_supplied_code(code)
                && !KNOWN_PROBLEMS.iter().any(|known| known.code() == code) =>
        {
            return Ok(DiscoveryClientError::UnrecognizedProblem {
                status: status.as_u16(),
                problem_type: body.type_uri,
                code: Some(code.clone()),
                trace_id,
            });
        }
        Some(_) => return Err(DiscoveryClientError::Protocol),
    }
    Ok(DiscoveryClientError::Problem {
        status: status.as_u16(),
        problem,
    })
}

const KNOWN_PROBLEMS: [DiscoveryProblem; 4] = [
    DiscoveryProblem::InvalidRequest,
    DiscoveryProblem::NotFound,
    DiscoveryProblem::ResultBoundExceeded,
    DiscoveryProblem::Unavailable,
];

fn known_problem_type(type_uri: &str) -> bool {
    matches!(
        type_uri,
        "https://id.registrystack.org/problems/registry-discovery/invalid-request"
            | "https://id.registrystack.org/problems/registry-discovery/not-found"
            | "https://id.registrystack.org/problems/registry-discovery/result-bound-exceeded"
            | "https://id.registrystack.org/problems/registry-discovery/unavailable"
    )
}

fn valid_unrecognized_problem(body: &ProblemBody, status: StatusCode) -> bool {
    const TYPE_BASE: &str = "https://id.registrystack.org/problems/registry-discovery/";
    let Some(code) = body.type_uri.strip_prefix(TYPE_BASE) else {
        return false;
    };
    (status.is_client_error() || status.is_server_error())
        && valid_problem_code(code)
        && body.type_uri.chars().count() <= 256
        && url::Url::parse(&body.type_uri).is_ok_and(|uri| uri.as_str() == body.type_uri)
}

/// A supplied code is dot-separated lowercase kebab segments, the shape of
/// both the current `family.reason` codes and the older type-suffix codes.
fn valid_supplied_code(code: &str) -> bool {
    code.len() <= 128 && code.split('.').all(valid_problem_code)
}

fn valid_problem_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 128
        && code.split('-').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn validate_resolve_request(
    request: &EvidenceTypeResolveRequest,
) -> Result<(), DiscoveryClientError> {
    if !valid_uri_identifier(&request.requirement_id)
        || request
            .jurisdiction
            .as_deref()
            .is_some_and(|value| !valid_uri_identifier(value))
    {
        return Err(DiscoveryClientError::Query);
    }
    Ok(())
}

fn validate_resolve_response(
    request: &EvidenceTypeResolveRequest,
    response: &EvidenceTypeResolveResponse,
) -> Result<(), DiscoveryClientError> {
    if response.requirement_id != request.requirement_id
        || response.jurisdiction != request.jurisdiction
    {
        return Err(DiscoveryClientError::Protocol);
    }
    validate_resolve_response_shape(response)
}

pub(crate) fn validate_resolve_response_shape(
    response: &EvidenceTypeResolveResponse,
) -> Result<(), DiscoveryClientError> {
    if !valid_uri_identifier(&response.requirement_id)
        || response
            .jurisdiction
            .as_deref()
            .is_some_and(|value| !valid_uri_identifier(value))
        || !valid_digest(&response.mapping_revision)
        || response.alternatives.len() > MAXIMUM_RESULT_ALTERNATIVES
    {
        return Err(DiscoveryClientError::Protocol);
    }
    for alternative in &response.alternatives {
        if !valid_uri_identifier(&alternative.evidence_type_list_id)
            || alternative.evidence_type_ids.is_empty()
            || alternative.evidence_type_ids.len() > MAXIMUM_EVIDENCE_TYPES_PER_ALTERNATIVE
            || alternative
                .evidence_type_ids
                .iter()
                .any(|value| !valid_uri_identifier(value))
            || alternative
                .evidence_type_ids
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
            || !valid_uri_identifier(&alternative.mapping_id)
            || !valid_uri_identifier(&alternative.mapping_authority_id)
        {
            return Err(DiscoveryClientError::Protocol);
        }
    }
    if response
        .alternatives
        .windows(2)
        .any(|pair| pair[0].evidence_type_list_id >= pair[1].evidence_type_list_id)
    {
        return Err(DiscoveryClientError::Protocol);
    }
    if let Some(first) = response.alternatives.first() {
        if response.alternatives.iter().any(|alternative| {
            alternative.mapping_id != first.mapping_id
                || alternative.mapping_authority_id != first.mapping_authority_id
        }) {
            return Err(DiscoveryClientError::Protocol);
        }
    }
    Ok(())
}

fn validate_search_response(
    filters: &ServiceFilters,
    response: &ServiceSearchResponse,
) -> Result<(), DiscoveryClientError> {
    validate_search_response_shape(response)?;
    if response
        .items
        .iter()
        .any(|service| !service_matches_filters(service, filters))
    {
        return Err(DiscoveryClientError::Protocol);
    }
    Ok(())
}

pub(crate) fn validate_search_response_shape(
    response: &ServiceSearchResponse,
) -> Result<(), DiscoveryClientError> {
    if !valid_digest(&response.catalog_revision) || response.items.len() > MAXIMUM_RESULT_RECORDS {
        return Err(DiscoveryClientError::Protocol);
    }
    for service in &response.items {
        validate_service(service).map_err(|_| DiscoveryClientError::Protocol)?;
    }
    Ok(())
}

fn service_query(filters: &ServiceFilters) -> Result<String, DiscoveryClientError> {
    validate_service_filters(filters).map_err(|_| DiscoveryClientError::Query)?;
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for value in &filters.record_id {
        serializer.append_pair("recordId", value);
    }
    for value in &filters.service_id {
        serializer.append_pair("serviceId", value);
    }
    for _ in &filters.service_kind {
        serializer.append_pair("serviceKind", "evidence");
    }
    for (name, values) in [
        ("jurisdiction", &filters.jurisdiction),
        ("conformsTo", &filters.conforms_to),
        ("evidenceType", &filters.evidence_type),
    ] {
        for value in values {
            serializer.append_pair(name, value);
        }
    }
    let query = serializer.finish();
    if query.len() > MAXIMUM_QUERY_BYTES {
        return Err(DiscoveryClientError::Query);
    }
    Ok(query)
}

#[cfg(test)]
#[path = "openapi_tests.rs"]
mod openapi_tests;

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::extract::State;
    use axum::http::header::LOCATION;
    use axum::http::{Request, Response};
    use axum::routing::any;
    use axum::Router;
    use registry_discovery::{catalog_revision, ServiceRecord};
    use serde_json::json;
    use tokio::net::TcpListener;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone, Copy)]
    enum Mode {
        Valid,
        Redirect,
        Oversized,
        UppercaseSuccessMediaType,
        UppercaseProblemMediaType,
        UnexpectedSuccessStatus,
        WrongProblemTitle,
        AdditiveResponses,
        AdditiveProblem,
        UnknownProblem,
        UnknownServiceKind,
        InvalidKnownFieldType,
        DuplicateResponseMember,
        DuplicateNestedResponseMember,
        WrongMediaType,
        DuplicateMediaType,
    }

    #[derive(Clone)]
    struct TestState {
        mode: Mode,
        redirected: Arc<AtomicUsize>,
    }

    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

    struct CapturedLogWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedLogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log capture").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> MakeWriter<'writer> for CapturedLogs {
        type Writer = CapturedLogWriter;

        fn make_writer(&'writer self) -> Self::Writer {
            CapturedLogWriter(Arc::clone(&self.0))
        }
    }

    fn service() -> ServiceRecord {
        ServiceRecord {
            record_id: "record-a".into(),
            binding_id: "urn:binding:a".into(),
            service_id: "urn:service".into(),
            service_kind: ServiceKind::Evidence,
            title: "Evidence".into(),
            description: "Evidence service".into(),
            endpoint_url: "https://provider.example/evidence".into(),
            publisher_id: None,
            operator_id: None,
            registry_authority_id: None,
            legal_issuer_id: None,
            technical_provider_id: None,
            jurisdictions: vec!["urn:jurisdiction".into()],
            conforms_to: vec!["urn:profile".into()],
            evidence_type_ids: vec!["urn:evidence".into()],
            semantic_class_ids: Vec::new(),
            operation_family_ids: Vec::new(),
            origin_id: "origin-a".into(),
            origin_url: "https://provider.example/catalog.jsonld".into(),
            origin_content_digest: format!("sha256:{}", "1".repeat(64)),
            origin_fetched_at: "2026-08-14T00:00:00Z".into(),
        }
    }

    async fn handler(State(state): State<TestState>, request: Request<Body>) -> Response<Body> {
        match state.mode {
            Mode::Redirect => {
                let mut response = Response::new(Body::empty());
                *response.status_mut() = StatusCode::FOUND;
                response.headers_mut().insert(
                    LOCATION,
                    "/redirected".parse().expect("valid redirect location"),
                );
                response
            }
            Mode::Oversized => json_response(json!({ "padding": "x".repeat(8192) })),
            Mode::UppercaseSuccessMediaType => search_response("Application/JSON; charset=utf-8"),
            Mode::UppercaseProblemMediaType => {
                response_with_media_type(
                    StatusCode::BAD_REQUEST,
                    "Application/Problem+JSON; charset=\"utf-8\"",
                    br#"{"type":"https://id.registrystack.org/problems/registry-discovery/invalid-request","title":"Invalid request","status":400}"#.to_vec(),
                )
            }
            Mode::UnexpectedSuccessStatus
                if request.uri().path().ends_with("evidence-types/resolve") =>
            {
                response_with_media_type(
                    StatusCode::PARTIAL_CONTENT,
                    JSON,
                    serde_json::to_vec(&json!({
                        "requirementId": "urn:requirement",
                        "mappingRevision": format!("sha256:{}", "2".repeat(64)),
                        "alternatives": []
                    }))
                    .unwrap(),
                )
            }
            Mode::UnexpectedSuccessStatus => {
                let mut response = search_response(JSON);
                *response.status_mut() = StatusCode::CREATED;
                response
            }
            Mode::WrongProblemTitle => response_with_media_type(
                StatusCode::BAD_REQUEST,
                PROBLEM_JSON,
                br#"{"type":"https://id.registrystack.org/problems/registry-discovery/invalid-request","title":"Another title","status":400}"#.to_vec(),
            ),
            Mode::AdditiveProblem => response_with_media_type(
                StatusCode::BAD_REQUEST,
                PROBLEM_JSON,
                br#"{"type":"https://id.registrystack.org/problems/registry-discovery/invalid-request","title":"Invalid request","status":400,"futureRecovery":{"retry":false}}"#.to_vec(),
            ),
            Mode::UnknownProblem => response_with_media_type(
                StatusCode::CONFLICT,
                PROBLEM_JSON,
                br#"{"type":"https://id.registrystack.org/problems/registry-discovery/future-conflict","title":"Future conflict","status":409,"code":"future-conflict","futureRecovery":{"retry":false}}"#.to_vec(),
            ),
            Mode::WrongMediaType => search_response("text/plain"),
            Mode::DuplicateMediaType => {
                let mut response = search_response(JSON);
                response.headers_mut().append(
                    CONTENT_TYPE,
                    reqwest::header::HeaderValue::from_static(JSON),
                );
                response
            }
            Mode::DuplicateResponseMember => response_with_media_type(
                StatusCode::OK,
                JSON,
                br#"{"catalogRevision":"sha256:1111111111111111111111111111111111111111111111111111111111111111","catalogRevision":"sha256:1111111111111111111111111111111111111111111111111111111111111111","items":[]}"#.to_vec(),
            ),
            Mode::DuplicateNestedResponseMember => response_with_media_type(
                StatusCode::OK,
                JSON,
                br#"{"requirementId":"urn:requirement","mappingRevision":"sha256:2222222222222222222222222222222222222222222222222222222222222222","alternatives":[{"evidenceTypeListId":"urn:list","evidenceTypeListId":"urn:list","evidenceTypeIds":["urn:evidence"],"mappingId":"urn:mapping","mappingAuthorityId":"urn:authority"}]}"#.to_vec(),
            ),
            Mode::UnknownServiceKind => {
                let service = service();
                let mut value = serde_json::to_value(service).unwrap();
                value["serviceKind"] = json!("future-service");
                json_response(json!({
                    "catalogRevision": format!("sha256:{}", "1".repeat(64)),
                    "items": [value]
                }))
            }
            Mode::InvalidKnownFieldType => {
                let service = service();
                json_response(json!({
                    "catalogRevision": false,
                    "items": [service]
                }))
            }
            Mode::AdditiveResponses
                if request.uri().path().ends_with("evidence-types/resolve") =>
            {
                json_response(json!({
                    "requirementId": "urn:requirement",
                    "mappingRevision": format!("sha256:{}", "2".repeat(64)),
                    "alternatives": [{
                        "evidenceTypeListId": "urn:list",
                        "evidenceTypeIds": ["urn:evidence"],
                        "mappingId": "urn:mapping",
                        "mappingAuthorityId": "urn:authority",
                        "futureAlternativeMetadata": {"label": "ignored"}
                    }],
                    "futureResolutionMetadata": {"label": "ignored"}
                }))
            }
            Mode::AdditiveResponses => {
                let service = service();
                let revision = catalog_revision(std::slice::from_ref(&service)).unwrap();
                let mut value = serde_json::to_value(service).unwrap();
                value["futureServiceMetadata"] = json!({"label": "ignored"});
                json_response(json!({
                    "catalogRevision": revision,
                    "items": [value],
                    "futureSearchMetadata": {"label": "ignored"}
                }))
            }
            Mode::Valid if request.uri().path().ends_with("evidence-types/resolve") => {
                json_response(json!({
                    "requirementId": "urn:requirement",
                    "mappingRevision": format!("sha256:{}", "2".repeat(64)),
                    "alternatives": []
                }))
            }
            Mode::Valid => {
                let service = service();
                json_response(json!({
                    "catalogRevision": catalog_revision(std::slice::from_ref(&service)).unwrap(),
                    "items": [service]
                }))
            }
        }
    }

    async fn redirected(State(state): State<TestState>) -> Response<Body> {
        state.redirected.fetch_add(1, Ordering::SeqCst);
        json_response(json!({}))
    }

    fn json_response(value: serde_json::Value) -> Response<Body> {
        response_with_media_type(StatusCode::OK, JSON, serde_json::to_vec(&value).unwrap())
    }

    fn search_response(media_type: &'static str) -> Response<Body> {
        let service = service();
        response_with_media_type(
            StatusCode::OK,
            media_type,
            serde_json::to_vec(&json!({
                "catalogRevision": catalog_revision(std::slice::from_ref(&service)).unwrap(),
                "items": [service]
            }))
            .unwrap(),
        )
    }

    fn response_with_media_type(
        status: StatusCode,
        media_type: &'static str,
        bytes: Vec<u8>,
    ) -> Response<Body> {
        let mut response = Response::new(Body::from(bytes));
        *response.status_mut() = status;
        response.headers_mut().insert(
            CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static(media_type),
        );
        response
    }

    async fn client(mode: Mode, maximum: u64) -> (DiscoveryClient, TestState) {
        let state = TestState {
            mode,
            redirected: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route("/redirected", any(redirected))
            .route("/{*path}", any(handler))
            .with_state(state.clone());
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let config = DiscoveryClientConfig::new_without_peer_policy(
            url::Url::parse(&format!("http://{address}")).unwrap(),
        )
        .with_maximum_response_bytes(maximum);
        (DiscoveryClient::new(config).unwrap(), state)
    }

    fn legacy_problem() -> serde_json::Value {
        json!({"type":"https://id.registrystack.org/problems/registry-discovery/invalid-request",
            "title":"Invalid request", "status":400})
    }

    async fn exchange_problem(
        body: serde_json::Value,
        traceparents: &[&str],
    ) -> DiscoveryClientError {
        exchange_response(
            StatusCode::BAD_REQUEST,
            PROBLEM_JSON,
            serde_json::to_vec(&body).unwrap(),
            traceparents,
            false,
        )
        .await
        .expect_err("fixture responds with a problem")
    }

    async fn exchange_response(
        status: StatusCode,
        media_type: &'static str,
        bytes: Vec<u8>,
        traceparents: &[&str],
        resolve: bool,
    ) -> Result<serde_json::Value, DiscoveryClientError> {
        let parents = traceparents
            .iter()
            .map(|value| reqwest::header::HeaderValue::from_str(value).unwrap())
            .collect::<Vec<_>>();
        let app = Router::new().route(
            "/{*path}",
            any(move || {
                let bytes = bytes.clone();
                let parents = parents.clone();
                async move {
                    let mut response = response_with_media_type(status, media_type, bytes);
                    for parent in parents {
                        response.headers_mut().append("traceparent", parent);
                    }
                    response
                }
            }),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = DiscoveryClient::new(DiscoveryClientConfig::new_without_peer_policy(
            url::Url::parse(&format!("http://{address}")).unwrap(),
        ))
        .unwrap();
        let result = if resolve {
            client
                .resolve_evidence_types(EvidenceTypeResolveRequest {
                    requirement_id: "urn:example:requirement".into(),
                    jurisdiction: None,
                })
                .await
                .map(|response| serde_json::to_value(response).unwrap())
        } else {
            client
                .search_services(ServiceFilters::default())
                .await
                .map(|response| serde_json::to_value(response).unwrap())
        };
        server.abort();
        result
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HttpResponseFixture {
        name: String,
        status: u16,
        media_type: String,
        body: String,
        #[serde(default)]
        traceparents: Vec<String>,
        kind: String,
        #[serde(default)]
        resolve: bool,
        problem: Option<String>,
        problem_type: Option<String>,
        code: Option<String>,
        trace_id: Option<String>,
    }

    #[tokio::test]
    async fn shared_raw_http_responses_preserve_the_reader_contract() {
        let cases: Vec<HttpResponseFixture> =
            serde_json::from_str(include_str!("../tests/fixtures/http-responses.json")).unwrap();
        for case in cases {
            let parents: Vec<_> = case.traceparents.iter().map(String::as_str).collect();
            let media_type = match case.media_type.as_str() {
                JSON => JSON,
                PROBLEM_JSON => PROBLEM_JSON,
                _ => panic!("unexpected fixture media type"),
            };
            let result = exchange_response(
                StatusCode::from_u16(case.status).unwrap(),
                media_type,
                case.body.into_bytes(),
                &parents,
                case.resolve,
            )
            .await;
            if case.kind == "success" {
                let response = result.expect(&case.name);
                assert_eq!(response["items"][0]["recordId"], "record-a");
                assert!(response.get("futureSearchMetadata").is_none());
                assert!(response["items"][0].get("futureServiceMetadata").is_none());
                continue;
            }
            let error = result.expect_err(&case.name);
            if case.kind == "protocol" {
                assert_eq!(error, DiscoveryClientError::Protocol, "{}", case.name);
            } else if case.problem.is_some() {
                let DiscoveryClientError::Problem { status, problem } = &error else {
                    panic!("{}: {error}", case.name);
                };
                assert_eq!(*status, case.status, "{}", case.name);
                assert_eq!(Some(problem.code()), case.code.as_deref(), "{}", case.name);
            } else {
                let DiscoveryClientError::UnrecognizedProblem {
                    status,
                    problem_type,
                    code,
                    ..
                } = &error
                else {
                    panic!("{}: {error}", case.name);
                };
                assert_eq!(*status, case.status, "{}", case.name);
                assert_eq!(
                    Some(problem_type),
                    case.problem_type.as_ref(),
                    "{}",
                    case.name
                );
                assert_eq!(code, &case.code, "{}", case.name);
                assert_eq!(
                    DiscoveryClientError::trace_id(&error),
                    case.trace_id.as_deref(),
                    "{}",
                    case.name
                );
                assert!(
                    !format!("{error:?} {error}").contains(problem_type),
                    "{}",
                    case.name
                );
                if let Some(code) = code {
                    assert!(
                        !format!("{error:?} {error}").contains(code),
                        "{}",
                        case.name
                    );
                }
            }
            assert!(!format!("{error:?} {error}").contains("service-text-canary"));
            assert!(!format!("{error:?} {error}").contains("service-detail-canary"));
        }
    }

    #[tokio::test]
    async fn problem_classification_ignores_the_response_traceparent() {
        const TRACE: &str = "11111111111111111111111111111111";
        const HEADER: &str = "00-11111111111111111111111111111111-2222222222222222-01";
        let mut current = legacy_problem();
        current["code"] = json!("request.invalid");
        current["detail"] = json!("Different safe guidance from a compatible server.");
        current["traceId"] = json!(TRACE);
        current["futureRecovery"] = json!({"retry":false});
        for body in [legacy_problem(), current.clone()] {
            for headers in [
                vec![],
                vec![HEADER],
                vec!["00-33333333333333333333333333333333-2222222222222222-01"],
                vec![HEADER, HEADER],
                vec!["invalid"],
            ] {
                assert!(
                    matches!(
                        exchange_problem(body.clone(), &headers).await,
                        DiscoveryClientError::Problem {
                            problem: DiscoveryProblem::InvalidRequest,
                            ..
                        }
                    ),
                    "traceparent {headers:?} must not change the classification"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_known_problem_cannot_carry_another_known_problems_code_or_a_malformed_one() {
        for value in [
            json!("service.unavailable"),
            json!(null),
            json!("Not A Code"),
        ] {
            let mut body = legacy_problem();
            body["code"] = value;
            assert!(matches!(
                exchange_problem(body, &[]).await,
                DiscoveryClientError::Protocol
            ));
        }
    }

    /// A 1.x server may add a more specific code under an existing type. The
    /// client keeps that type and code instead of reporting a protocol failure.
    #[tokio::test]
    async fn a_known_problem_type_with_a_new_code_keeps_its_type_and_code() {
        let mut body = legacy_problem();
        body["code"] = json!("request.query-too-long");
        assert_eq!(
            exchange_problem(body, &[]).await,
            DiscoveryClientError::UnrecognizedProblem {
                status: 400,
                problem_type:
                    "https://id.registrystack.org/problems/registry-discovery/invalid-request"
                        .into(),
                code: Some("request.query-too-long".into()),
                trace_id: None,
            }
        );
    }

    #[tokio::test]
    async fn a_known_problem_type_at_another_status_is_a_protocol_failure() {
        let body = json!({
            "type": "https://id.registrystack.org/problems/registry-discovery/not-found",
            "status": 400,
            "title": "Reworded not found",
            "code": "request.not-found",
        });
        assert_eq!(
            exchange_problem(body, &[]).await,
            DiscoveryClientError::Protocol
        );
    }

    #[test]
    fn each_known_problem_names_its_code() {
        for (problem, code) in [
            (DiscoveryProblem::InvalidRequest, "request.invalid"),
            (DiscoveryProblem::NotFound, "request.not-found"),
            (
                DiscoveryProblem::ResultBoundExceeded,
                "request.result-bound-exceeded",
            ),
            (DiscoveryProblem::Unavailable, "service.unavailable"),
        ] {
            assert_eq!(problem.code(), code);
        }
    }

    #[tokio::test]
    async fn real_client_resolves_and_searches_in_one_exact_exchange_each() {
        let (client, _) = client(Mode::Valid, 1024 * 1024).await;
        let resolved = client
            .resolve_evidence_types(EvidenceTypeResolveRequest {
                requirement_id: "urn:requirement".into(),
                jurisdiction: None,
            })
            .await
            .unwrap();
        assert!(resolved.alternatives.is_empty());

        let mut filters = ServiceFilters::default();
        filters.evidence_type.push("urn:evidence".into());
        let searched = client.search_services(filters).await.unwrap();
        assert_eq!(searched.items[0].record_id, "record-a");
    }

    #[test]
    fn resolve_response_refuses_an_over_bound_evidence_type_list() {
        let request = EvidenceTypeResolveRequest {
            requirement_id: "urn:example:requirement".into(),
            jurisdiction: None,
        };
        let response = EvidenceTypeResolveResponse {
            requirement_id: request.requirement_id.clone(),
            jurisdiction: None,
            mapping_revision: format!("sha256:{}", "2".repeat(64)),
            alternatives: vec![registry_discovery::ResolvedAlternative {
                evidence_type_list_id: "urn:example:list".into(),
                evidence_type_ids: (0..=MAXIMUM_EVIDENCE_TYPES_PER_ALTERNATIVE)
                    .map(|index| format!("urn:example:evidence:{index:03}"))
                    .collect(),
                mapping_id: "urn:example:mapping".into(),
                mapping_authority_id: "urn:example:authority".into(),
            }],
        };

        assert_eq!(
            validate_resolve_response(&request, &response),
            Err(DiscoveryClientError::Protocol)
        );
    }

    #[test]
    fn resolve_response_refuses_mixed_mapping_provenance() {
        let request = EvidenceTypeResolveRequest {
            requirement_id: "urn:example:requirement".into(),
            jurisdiction: None,
        };
        let response = EvidenceTypeResolveResponse {
            requirement_id: request.requirement_id.clone(),
            jurisdiction: None,
            mapping_revision: format!("sha256:{}", "2".repeat(64)),
            alternatives: vec![
                registry_discovery::ResolvedAlternative {
                    evidence_type_list_id: "urn:example:list:a".into(),
                    evidence_type_ids: vec!["urn:example:evidence:a".into()],
                    mapping_id: "urn:example:mapping:a".into(),
                    mapping_authority_id: "urn:example:authority".into(),
                },
                registry_discovery::ResolvedAlternative {
                    evidence_type_list_id: "urn:example:list:b".into(),
                    evidence_type_ids: vec!["urn:example:evidence:b".into()],
                    mapping_id: "urn:example:mapping:b".into(),
                    mapping_authority_id: "urn:example:authority".into(),
                },
            ],
        };

        assert_eq!(
            validate_resolve_response(&request, &response),
            Err(DiscoveryClientError::Protocol)
        );
    }

    #[test]
    fn search_response_accepts_schema_valid_item_order() {
        let first = service();
        let mut second = first.clone();
        second.record_id = "record-b".into();
        let response = ServiceSearchResponse {
            catalog_revision: format!("sha256:{}", "2".repeat(64)),
            items: vec![second, first],
        };

        validate_search_response(&ServiceFilters::default(), &response)
            .expect("the wire contract does not rank or order search results");
    }

    #[test]
    fn query_serialization_preserves_fragment_iris_as_values() {
        let fragment = "https://example.org/vocabulary#AdultStatus";
        let mut filters = ServiceFilters::default();
        filters.evidence_type.push(fragment.into());

        let query = service_query(&filters).expect("valid fragment IRI filter");
        assert!(!query.contains('#'));
        assert_eq!(
            url::form_urlencoded::parse(query.as_bytes()).collect::<Vec<_>>(),
            [("evidenceType".into(), fragment.into())]
        );
    }

    #[test]
    fn query_serialization_enforces_the_shared_aggregate_character_budget() {
        let mut filters = ServiceFilters::default();
        filters
            .record_id
            .push("a".repeat(registry_discovery::MAXIMUM_IDENTIFIER_CHARACTERS));
        filters.record_id.push("b".repeat(
            registry_discovery::MAXIMUM_QUERY_VALUE_CHARACTERS
                - registry_discovery::MAXIMUM_IDENTIFIER_CHARACTERS,
        ));
        let boundary = service_query(&filters).expect("the aggregate boundary serializes");
        assert!(boundary.len() <= MAXIMUM_QUERY_BYTES);

        filters.record_id[1].push('b');
        assert_eq!(service_query(&filters), Err(DiscoveryClientError::Query));
    }

    #[tokio::test]
    async fn success_media_type_token_is_case_insensitive_after_parameter_parsing() {
        let (client, _) = client(Mode::UppercaseSuccessMediaType, 1024 * 1024).await;
        assert!(client
            .search_services(ServiceFilters::default())
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn only_status_200_is_accepted_for_search_and_resolution() {
        let (client, _) = client(Mode::UnexpectedSuccessStatus, 1024 * 1024).await;
        assert_eq!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Protocol)
        );
        assert_eq!(
            client
                .resolve_evidence_types(EvidenceTypeResolveRequest {
                    requirement_id: "urn:requirement".into(),
                    jurisdiction: None,
                })
                .await,
            Err(DiscoveryClientError::Protocol)
        );
    }

    #[tokio::test]
    async fn problem_media_type_token_is_case_insensitive_after_parameter_parsing() {
        let (client, _) = client(Mode::UppercaseProblemMediaType, 1024 * 1024).await;
        assert_eq!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Problem {
                status: 400,
                problem: DiscoveryProblem::InvalidRequest,
            })
        );
    }

    #[tokio::test]
    async fn problem_title_and_detail_never_change_the_known_problem() {
        let (client, _) = client(Mode::WrongProblemTitle, 1024 * 1024).await;
        assert_eq!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Problem {
                status: 400,
                problem: DiscoveryProblem::InvalidRequest,
            })
        );
        let mut reworded = legacy_problem();
        reworded["title"] = json!("Reworded title");
        reworded["detail"] = json!("Reworded guidance from a compatible server.");
        reworded["code"] = json!("request.invalid");
        assert_eq!(
            exchange_problem(reworded, &[]).await,
            DiscoveryClientError::Problem {
                status: 400,
                problem: DiscoveryProblem::InvalidRequest,
            }
        );
    }

    #[tokio::test]
    async fn real_client_ignores_additive_response_members_at_every_response_level() {
        let (client, _) = client(Mode::AdditiveResponses, 1024 * 1024).await;

        let searched = client
            .search_services(ServiceFilters::default())
            .await
            .expect("an older client accepts additive search response members");
        assert_eq!(searched.items[0].record_id, "record-a");

        let resolved = client
            .resolve_evidence_types(EvidenceTypeResolveRequest {
                requirement_id: "urn:requirement".into(),
                jurisdiction: None,
            })
            .await
            .expect("an older client accepts additive resolution response members");
        assert_eq!(resolved.alternatives[0].evidence_type_list_id, "urn:list");
    }

    #[tokio::test]
    async fn problem_extensions_are_ignored_for_a_known_problem() {
        let (client, _) = client(Mode::AdditiveProblem, 1024 * 1024).await;
        assert_eq!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Problem {
                status: 400,
                problem: DiscoveryProblem::InvalidRequest,
            })
        );
    }

    #[tokio::test]
    async fn an_unrecognized_problem_keeps_its_type_and_code_and_drops_service_text() {
        let (client, _) = client(Mode::UnknownProblem, 1024 * 1024).await;
        let error = client
            .search_services(ServiceFilters::default())
            .await
            .expect_err("an unrecognized problem remains an HTTP error");
        assert_eq!(
            error,
            DiscoveryClientError::UnrecognizedProblem {
                status: 409,
                problem_type:
                    "https://id.registrystack.org/problems/registry-discovery/future-conflict"
                        .into(),
                code: Some("future-conflict".into()),
                trace_id: None,
            }
        );
        let rendered = format!("{error:?} {error}");
        assert!(!rendered.contains("Future conflict"));
        assert!(!rendered.contains("futureRecovery"));
    }

    #[tokio::test]
    async fn an_unrecognized_problem_decodes_whatever_its_title_and_without_a_code() {
        let body = json!({
            "type": "https://id.registrystack.org/problems/registry-discovery/future-limit",
            "title": "x".repeat(400),
            "status": 400,
            "detail": "Guidance from a newer server.",
        });
        assert_eq!(
            exchange_problem(body.clone(), &[]).await,
            DiscoveryClientError::UnrecognizedProblem {
                status: 400,
                problem_type:
                    "https://id.registrystack.org/problems/registry-discovery/future-limit".into(),
                code: None,
                trace_id: None,
            }
        );
        for code in [json!("Not A Code"), json!(7), json!("")] {
            let mut refused = body.clone();
            refused["code"] = code;
            assert_eq!(
                exchange_problem(refused, &[]).await,
                DiscoveryClientError::Protocol
            );
        }
    }

    #[tokio::test]
    async fn unknown_known_field_meaning_is_refused() {
        let (client, _) = client(Mode::UnknownServiceKind, 1024 * 1024).await;
        assert_eq!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Protocol)
        );
    }

    #[tokio::test]
    async fn invalid_known_response_fields_are_refused() {
        let (client, _) = client(Mode::InvalidKnownFieldType, 1024 * 1024).await;
        assert_eq!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Protocol)
        );
    }

    #[tokio::test]
    async fn duplicate_response_members_are_still_refused_at_every_level() {
        let (search_client, _) = client(Mode::DuplicateResponseMember, 1024 * 1024).await;
        assert_eq!(
            search_client
                .search_services(ServiceFilters::default())
                .await,
            Err(DiscoveryClientError::Protocol)
        );

        let (resolve_client, _) = client(Mode::DuplicateNestedResponseMember, 1024 * 1024).await;
        assert_eq!(
            resolve_client
                .resolve_evidence_types(EvidenceTypeResolveRequest {
                    requirement_id: "urn:requirement".into(),
                    jurisdiction: None,
                })
                .await,
            Err(DiscoveryClientError::Protocol)
        );
    }

    #[tokio::test]
    async fn wrong_response_media_type_is_refused() {
        let (client, _) = client(Mode::WrongMediaType, 1024 * 1024).await;
        assert_eq!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Protocol)
        );
    }

    #[tokio::test]
    async fn duplicate_response_media_type_headers_are_refused() {
        let (client, _) = client(Mode::DuplicateMediaType, 1024 * 1024).await;
        assert_eq!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Protocol)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn client_diagnostics_never_log_request_values() {
        let query_canary = "urn:example:secret-filter-canary";
        let requirement_canary = "urn:example:secret-requirement-canary";
        let logs = CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::INFO)
            .with_writer(logs.clone())
            .finish();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        let (client, _) = client(Mode::Valid, 1024 * 1024).await;

        let mut filters = ServiceFilters::default();
        filters.evidence_type.push(query_canary.into());
        let _ = client.search_services(filters).await;
        let _ = client
            .resolve_evidence_types(EvidenceTypeResolveRequest {
                requirement_id: requirement_canary.into(),
                jurisdiction: None,
            })
            .await;

        let rendered = String::from_utf8(logs.0.lock().expect("log capture").clone())
            .expect("JSON logs are UTF-8");
        assert!(!rendered.contains(query_canary));
        assert!(!rendered.contains(requirement_canary));
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let (client, state) = client(Mode::Redirect, 1024).await;
        assert_eq!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Protocol)
        );
        assert_eq!(state.redirected.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn response_bytes_are_bounded() {
        let (client, _) = client(Mode::Oversized, 1024).await;
        assert!(matches!(
            client.search_services(ServiceFilters::default()).await,
            Err(DiscoveryClientError::Transport {
                kind: registry_platform_httputil::TransportKind::ResponseTooLarge
            })
        ));
    }

    #[test]
    fn config_debug_never_renders_the_full_url() {
        let config = DiscoveryClientConfig::new_without_peer_policy(
            url::Url::parse("https://secret-host-canary.invalid/private-path").unwrap(),
        );
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("secret-host-canary"));
        assert!(!rendered.contains("private-path"));
    }

    #[test]
    fn production_client_requires_https_and_permits_only_explicit_loopback_http() {
        let public_http = DiscoveryClientConfig::new_without_peer_policy(
            url::Url::parse("http://discovery.example.invalid").unwrap(),
        );
        assert!(matches!(
            DiscoveryClient::new(public_http),
            Err(DiscoveryClientError::Configuration)
        ));
        let loopback = DiscoveryClientConfig::new_without_peer_policy(
            url::Url::parse("http://127.0.0.1:8080").unwrap(),
        );
        assert!(DiscoveryClient::new(loopback).is_ok());
    }
}

#[cfg(test)]
mod peer_posture_tests {
    use super::*;
    use axum::http::header::{HeaderMap, HeaderValue};
    use axum::{routing::any, Router};

    #[tokio::test]
    async fn response_posture_follows_the_peer_policy() {
        for posture in [None, Some("production"), Some("development")] {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert(
                "traceparent",
                HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            );
            if let Some(posture) = posture {
                headers.insert("registry-posture", HeaderValue::from_static(posture));
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url =
                url::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
            let server = tokio::spawn(async move {
                let router = Router::new().fallback(any(move || async move { (headers, r#"{}"#) }));
                axum::serve(listener, router).await.unwrap();
            });
            for policy in [
                PeerPolicy::RefuseDevelopmentPeer,
                PeerPolicy::AcceptDevelopmentPeer,
            ] {
                let client =
                    DiscoveryClient::new(DiscoveryClientConfig::new(url.clone(), policy)).unwrap();
                let response = client
                    .exchange::<serde_json::Value, ()>(Method::GET, "v1/test", None, None)
                    .await;
                if posture == Some("development") && policy == PeerPolicy::RefuseDevelopmentPeer {
                    assert!(matches!(
                        response,
                        Err(DiscoveryClientError::DevelopmentPeer)
                    ));
                } else {
                    response.expect("peer response accepted");
                }
            }
            server.abort();
        }
    }
}
