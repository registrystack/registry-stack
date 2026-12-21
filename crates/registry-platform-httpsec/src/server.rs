//! HTTP security helpers for Axum/Tower registry services.
//!
//! The crate keeps browser-facing defaults small and explicit: common security
//! headers, request-body limits, and RFC 9457-style Problem Details responses.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::header::{HeaderName, HeaderValue, CONTENT_TYPE};
use axum::http::{HeaderMap, Request, Response, StatusCode};
use axum::response::IntoResponse;
use registry_platform_posture::{Posture, POSTURE_HEADER};
use serde::Serialize;
use serde_json::Value;
use tower::{Layer, Service};
use tower_http::limit::RequestBodyLimitLayer;
use ulid::Ulid;

use crate::{TraceContext, TraceId};

pub const DEFAULT_REQUEST_BODY_LIMIT_BYTES: usize = 1024 * 1024;
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
pub const MAXIMUM_IDEMPOTENCY_KEY_BYTES: usize = 256;
pub const IDEMPOTENCY_KEY_INVALID_CODE: &str = "idempotency.key-invalid";

/// Why a header that may appear at most once could not be read as text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SingleHeaderError {
    Duplicate,
    InvalidUtf8,
}

/// Read a header that may appear at most once, refusing duplicates even when
/// both occurrences carry the same bytes.
pub fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, SingleHeaderError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(SingleHeaderError::Duplicate);
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| SingleHeaderError::InvalidUtf8)
}

/// Why an `Idempotency-Key` header was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdempotencyKeyError {
    Missing,
    Duplicate,
    Invalid,
}

/// Whether `value` is a valid `Idempotency-Key`: 1 to 256 visible ASCII bytes
/// (`0x21..=0x7e`), allowing punctuation such as `,` and `;` and refusing
/// spaces, control bytes, and non-ASCII bytes.
#[must_use]
pub fn is_valid_idempotency_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAXIMUM_IDEMPOTENCY_KEY_BYTES
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Read an optional `Idempotency-Key`, refusing duplicate or malformed headers.
pub fn optional_idempotency_key(headers: &HeaderMap) -> Result<Option<&str>, IdempotencyKeyError> {
    match single_header(headers, IDEMPOTENCY_KEY_HEADER) {
        Ok(None) => Ok(None),
        Ok(Some(value)) if is_valid_idempotency_key(value) => Ok(Some(value)),
        Ok(Some(_)) => Err(IdempotencyKeyError::Invalid),
        Err(SingleHeaderError::Duplicate) => Err(IdempotencyKeyError::Duplicate),
        Err(SingleHeaderError::InvalidUtf8) => Err(IdempotencyKeyError::Invalid),
    }
}

/// Read a required `Idempotency-Key`, refusing missing, duplicate, or
/// malformed headers.
pub fn extract_idempotency_key(headers: &HeaderMap) -> Result<&str, IdempotencyKeyError> {
    optional_idempotency_key(headers)?.ok_or(IdempotencyKeyError::Missing)
}

impl TraceContext {
    /// Replace invalid or missing inbound `traceparent` values with a server-created trace.
    #[must_use]
    pub fn from_headers(headers: &HeaderMap) -> Self {
        Self::from_inbound(headers).unwrap_or_else(Self::server_created)
    }

    #[must_use]
    pub fn server_created() -> Self {
        let value = u128::from(Ulid::generate());
        Self {
            trace_id: TraceId::parse(&format!("{value:032x}"))
                .expect("a nonzero ULID is a canonical trace identifier"),
            span_id: fresh_span_id(),
            trace_flags: "01".into(),
        }
    }
}

// The request trace id is the one value `record_refusal!` takes from a request:
// it is a validated W3C trace id, so it carries no other caller text.
#[cfg(feature = "refusal-trace-id")]
impl registry_platform_authcommon::__refusal_trace_id_seal::Sealed for TraceId {}
#[cfg(feature = "refusal-trace-id")]
impl registry_platform_authcommon::RefusalTraceId for TraceId {}

fn fresh_span_id() -> String {
    let value = u128::from(Ulid::generate());
    let span = u64::try_from(value & u128::from(u64::MAX)).unwrap_or(1);
    format!("{:016x}", span.max(1))
}

/// The fixed, value-free Registry Stack problem envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProblemBody {
    #[serde(rename = "type")]
    pub type_uri: String,
    pub title: &'static str,
    pub status: u16,
    pub detail: &'static str,
    pub code: &'static str,
    pub trace_id: TraceId,
}

/// A content security policy built from static directive names.
///
/// Directives are emitted in a fixed order, and a directive with no sources is
/// omitted. `frame-ancestors 'none'` is always present.
#[derive(Debug, Clone)]
pub struct CspBuilder {
    default_src: Vec<&'static str>,
    script_src: Vec<&'static str>,
    style_src: Vec<&'static str>,
    img_src: Vec<&'static str>,
    connect_src: Vec<&'static str>,
    object_src: Vec<&'static str>,
    form_action: Vec<&'static str>,
}

impl CspBuilder {
    /// The same-origin baseline for services that serve their own assets.
    #[must_use]
    pub fn restrictive() -> Self {
        Self {
            default_src: vec!["'self'"],
            script_src: vec!["'self'"],
            style_src: vec!["'self'"],
            img_src: vec!["'self'", "data:"],
            connect_src: vec!["'self'"],
            object_src: vec!["'none'"],
            form_action: Vec::new(),
        }
    }

    /// A policy that loads nothing: `default-src 'none'` and
    /// `frame-ancestors 'none'`. Add only the directives a page needs.
    #[must_use]
    pub fn deny_by_default() -> Self {
        Self {
            default_src: vec!["'none'"],
            script_src: Vec::new(),
            style_src: Vec::new(),
            img_src: Vec::new(),
            connect_src: Vec::new(),
            object_src: Vec::new(),
            form_action: Vec::new(),
        }
    }

    /// Replace the `style-src` sources.
    ///
    /// # Panics
    ///
    /// Panics if `sources` is empty or a source is not one token of visible
    /// ASCII without `;` or `,`. Sources are code constants, never input.
    #[must_use]
    #[track_caller]
    pub fn with_style_src(mut self, sources: &[&'static str]) -> Self {
        self.style_src = checked_sources(sources);
        self
    }

    /// Restrict where a form on the page may submit, with `form-action`.
    /// `form-action` does not fall back to `default-src`, so a page with forms
    /// needs it even under [`CspBuilder::deny_by_default`].
    ///
    /// # Panics
    ///
    /// Panics if `sources` is empty or a source is not one token of visible
    /// ASCII without `;` or `,`. Sources are code constants, never input.
    #[must_use]
    #[track_caller]
    pub fn with_form_action(mut self, sources: &[&'static str]) -> Self {
        self.form_action = checked_sources(sources);
        self
    }

    pub fn header_value(&self) -> HeaderValue {
        let directives = [
            ("default-src", &self.default_src),
            ("script-src", &self.script_src),
            ("style-src", &self.style_src),
            ("img-src", &self.img_src),
            ("connect-src", &self.connect_src),
            ("object-src", &self.object_src),
            ("form-action", &self.form_action),
        ];
        let mut policy = String::new();
        for (name, sources) in directives {
            if sources.is_empty() {
                continue;
            }
            policy.push_str(name);
            policy.push(' ');
            policy.push_str(&sources.join(" "));
            policy.push_str("; ");
        }
        policy.push_str("frame-ancestors 'none'");
        HeaderValue::from_str(&policy)
            .expect("CSP built from static directive names is a valid header")
    }
}

#[track_caller]
fn checked_sources(sources: &[&'static str]) -> Vec<&'static str> {
    assert!(
        !sources.is_empty(),
        "a CSP directive names at least one source"
    );
    for source in sources {
        assert!(
            !source.is_empty()
                && source
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b';' && byte != b','),
            "a CSP source is one token of visible ASCII without `;` or `,`"
        );
    }
    sources.to_vec()
}

/// Default HSTS value applied by [`security_headers`]: two-year max-age with
/// `includeSubDomains`. Use [`SecurityHeadersLayer::without_hsts`] to disable
/// HSTS for deployments that terminate TLS upstream or serve plain HTTP.
pub const DEFAULT_HSTS_VALUE: &str = "max-age=63072000; includeSubDomains";

/// The shared response-header baseline for a service of the given posture.
///
/// A development process also marks every response with `Registry-Posture:
/// development`, overwriting a value a handler set. A production process sends
/// no mark, so an absent field makes no claim.
pub fn security_headers(csp: CspBuilder, posture: Posture) -> SecurityHeadersLayer {
    SecurityHeadersLayer {
        csp: csp.header_value(),
        hsts: Some(HeaderValue::from_static(DEFAULT_HSTS_VALUE)),
        posture,
    }
}

/// [`security_headers`] for a caller that does not yet hold a posture. It
/// behaves as production: no mark is sent.
pub fn security_headers_without_posture(csp: CspBuilder) -> SecurityHeadersLayer {
    security_headers(csp, Posture::Production)
}

/// A layer that only sets the posture mark, for routers that do not use
/// [`security_headers`]. A development process sets `Registry-Posture:
/// development` on every response, overwriting a handler value. A production
/// process sets nothing.
pub fn posture_mark(posture: Posture) -> PostureMarkLayer {
    PostureMarkLayer { posture }
}

fn mark_development<B>(response: &mut Response<B>, posture: Posture) {
    if posture == Posture::Development {
        response.headers_mut().insert(
            HeaderName::from_static(POSTURE_HEADER),
            HeaderValue::from_static(Posture::Development.as_str()),
        );
    }
}

#[derive(Debug, Clone)]
pub struct PostureMarkLayer {
    posture: Posture,
}

impl<S> Layer<S> for PostureMarkLayer {
    type Service = PostureMarkService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        PostureMarkService {
            inner,
            posture: self.posture,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PostureMarkService<S> {
    inner: S,
    posture: Posture,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for PostureMarkService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ResBody: Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let future = self.inner.call(request);
        let posture = self.posture;
        Box::pin(async move {
            let mut response = future.await?;
            mark_development(&mut response, posture);
            Ok(response)
        })
    }
}

#[derive(Debug, Clone)]
pub struct SecurityHeadersLayer {
    csp: HeaderValue,
    /// When `Some`, a `Strict-Transport-Security` header is inserted (if not
    /// already present) by the service. Set to `None` via
    /// [`SecurityHeadersLayer::without_hsts`] for deployments that terminate
    /// TLS upstream or serve plain HTTP.
    hsts: Option<HeaderValue>,
    posture: Posture,
}

impl SecurityHeadersLayer {
    /// Disable the default `Strict-Transport-Security` header for deployments
    /// that terminate TLS upstream (e.g. a load balancer or reverse proxy) or
    /// that intentionally serve plain HTTP (e.g. internal cluster traffic).
    #[must_use]
    pub fn without_hsts(mut self) -> Self {
        self.hsts = None;
        self
    }

    /// Override the `Strict-Transport-Security` header value.
    ///
    /// The default is `"max-age=63072000; includeSubDomains"`. Use this to
    /// add `preload` or reduce `max-age` for staged rollouts.
    #[must_use]
    pub fn with_hsts(mut self, value: HeaderValue) -> Self {
        self.hsts = Some(value);
        self
    }
}

impl<S> Layer<S> for SecurityHeadersLayer {
    type Service = SecurityHeadersService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SecurityHeadersService {
            inner,
            csp: self.csp.clone(),
            hsts: self.hsts.clone(),
            posture: self.posture,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecurityHeadersService<S> {
    inner: S,
    csp: HeaderValue,
    hsts: Option<HeaderValue>,
    posture: Posture,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for SecurityHeadersService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ResBody: Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let future = self.inner.call(request);
        let csp = self.csp.clone();
        let hsts = self.hsts.clone();
        let posture = self.posture;
        Box::pin(async move {
            let mut response = future.await?;
            insert_if_missing(
                &mut response,
                HeaderName::from_static("content-security-policy"),
                csp,
            );
            insert_if_missing(
                &mut response,
                HeaderName::from_static("x-content-type-options"),
                HeaderValue::from_static("nosniff"),
            );
            insert_if_missing(
                &mut response,
                HeaderName::from_static("referrer-policy"),
                HeaderValue::from_static("no-referrer"),
            );
            insert_if_missing(
                &mut response,
                HeaderName::from_static("x-frame-options"),
                HeaderValue::from_static("DENY"),
            );
            insert_if_missing(
                &mut response,
                HeaderName::from_static("permissions-policy"),
                HeaderValue::from_static(
                    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()",
                ),
            );
            insert_if_missing(
                &mut response,
                HeaderName::from_static("cross-origin-opener-policy"),
                HeaderValue::from_static("same-origin"),
            );
            if let Some(hsts_value) = hsts {
                insert_if_missing(
                    &mut response,
                    HeaderName::from_static("strict-transport-security"),
                    hsts_value,
                );
            }
            mark_development(&mut response, posture);
            Ok(response)
        })
    }
}

fn insert_if_missing<B>(response: &mut Response<B>, name: HeaderName, value: HeaderValue) {
    if !response.headers().contains_key(&name) {
        response.headers_mut().insert(name, value);
    }
}

pub fn corp_conditional() -> CorpConditionalLayer {
    CorpConditionalLayer
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CorpConditionalLayer;

impl<S> Layer<S> for CorpConditionalLayer {
    type Service = CorpConditionalService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CorpConditionalService { inner }
    }
}

#[derive(Debug, Clone)]
pub struct CorpConditionalService<S> {
    inner: S,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for CorpConditionalService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ResBody: Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let future = self.inner.call(request);
        Box::pin(async move {
            let mut response = future.await?;
            apply_conditional_corp(&mut response);
            Ok(response)
        })
    }
}

pub fn apply_conditional_corp<B>(response: &mut Response<B>) {
    let value = if response
        .headers()
        .contains_key("access-control-allow-origin")
    {
        HeaderValue::from_static("cross-origin")
    } else {
        HeaderValue::from_static("same-origin")
    };
    response.headers_mut().insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        value,
    );
}

pub fn request_body_limit(max_bytes: usize) -> RequestBodyLimitLayer {
    RequestBodyLimitLayer::new(max_bytes)
}

pub fn request_body_limit_default() -> RequestBodyLimitLayer {
    request_body_limit(DEFAULT_REQUEST_BODY_LIMIT_BYTES)
}

#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    #[serde(rename = "type")]
    pub type_uri: String,
    pub title: String,
    #[serde(serialize_with = "serialize_status_code")]
    pub status: StatusCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Problem {
    #[must_use]
    pub fn new(type_uri: &str, title: &str, status: StatusCode) -> Self {
        Self {
            type_uri: type_uri.to_string(),
            title: title.to_string(),
            status,
            detail: None,
            instance: None,
            extra: BTreeMap::new(),
        }
    }

    #[must_use]
    /// Set public response detail.
    ///
    /// Pass only client-safe text. Server causes, upstream messages, secrets,
    /// and raw validation internals belong in service logs, not this field.
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    #[must_use]
    pub fn with_extra(mut self, key: impl Into<String>, value: Value) -> Self {
        self.extra.insert(key.into(), value);
        self
    }

    pub fn into_response(self) -> axum::response::Response {
        let status = self.status;
        let mut response = (status, axum::Json(self)).into_response();
        response.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        response
    }
}

fn serialize_status_code<S>(status: &StatusCode, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_u16(status.as_u16())
}

pub mod problem {
    pub use super::Problem;
}

pub async fn body_limit_problem_response(_request: Request<Body>) -> Response<Body> {
    Problem::new(
        "https://id.registrystack.org/problems/registry-platform/request/body-too-large",
        "Payload Too Large",
        StatusCode::PAYLOAD_TOO_LARGE,
    )
    .detail("request body exceeds the configured limit")
    .into_response()
}

/// The class of an axum framework rejection a service re-answers in its own
/// problem vocabulary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameworkRejection {
    /// 400 Bad Request.
    Invalid,
    /// 413 Payload Too Large.
    BodyTooLarge,
    /// 415 Unsupported Media Type.
    UnsupportedMediaType,
    /// 422 Unprocessable Entity.
    Unprocessable,
}

/// Replace an axum framework rejection body with the service's own problem.
///
/// Extractors and layers answer 400, 413, 415 and 422 with bodies no caller
/// was promised. A response with those statuses that is not already
/// `application/problem+json` (compared exactly, ignoring only a parameter
/// after `;`) is replaced by `problem(kind)`, so every answer reads as the
/// service's one problem shape. Every other response, including a problem
/// response with one of those statuses, is returned unchanged.
pub fn normalize_framework_rejection<B>(
    response: Response<B>,
    problem: impl FnOnce(FrameworkRejection) -> Response<B>,
) -> Response<B> {
    let is_problem = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        == Some("application/problem+json");
    if is_problem {
        return response;
    }
    let kind = match response.status() {
        StatusCode::BAD_REQUEST => FrameworkRejection::Invalid,
        StatusCode::PAYLOAD_TOO_LARGE => FrameworkRejection::BodyTooLarge,
        StatusCode::UNSUPPORTED_MEDIA_TYPE => FrameworkRejection::UnsupportedMediaType,
        StatusCode::UNPROCESSABLE_ENTITY => FrameworkRejection::Unprocessable,
        _ => return response,
    };
    problem(kind)
}

/// An operator stop signal a service drains on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopSignal {
    /// SIGTERM, which a service manager and a container runtime send.
    #[cfg(unix)]
    Terminate,
    /// SIGINT on Unix, Ctrl-C on Windows; an interactive operator's stop.
    Interrupt,
}

impl StopSignal {
    /// The signals the platform delivers, in installation order.
    #[cfg(unix)]
    const PLATFORM: [Self; 2] = [Self::Terminate, Self::Interrupt];
    #[cfg(not(unix))]
    const PLATFORM: [Self; 1] = [Self::Interrupt];
}

/// A future that resolves when one installed signal arrives.
pub type StopWatch = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Resolve on the first SIGTERM (Unix) or Ctrl-C.
///
/// Every handler is installed before this returns, so a service that cannot
/// observe a stop request refuses to start instead of running with a signal
/// that would terminate it abruptly or never stop it. A handler that cannot be
/// installed is an error naming the operating system cause; it is never a wait
/// that no signal can end. Call it before binding a listener.
///
/// If a handler's signal stream later ends because the runtime's signal
/// driver is gone, the returned future resolves, so the service stops rather
/// than running with no way to be stopped.
pub fn shutdown_signal() -> io::Result<impl Future<Output = ()> + Send + 'static> {
    shutdown_signal_with(install_operating_system_signal)
}

/// [`shutdown_signal`] with the installer supplied, so a test can prove that
/// an install failure is returned and that either signal resolves the future.
/// `install` is called once for each signal in [`StopSignal::PLATFORM`] order,
/// and the first error is returned without installing the rest.
fn shutdown_signal_with<I>(mut install: I) -> io::Result<impl Future<Output = ()> + Send + 'static>
where
    I: FnMut(StopSignal) -> io::Result<StopWatch>,
{
    let mut watches = Vec::with_capacity(StopSignal::PLATFORM.len());
    for signal in StopSignal::PLATFORM {
        watches.push(install(signal)?);
    }
    Ok(std::future::poll_fn(move |context| {
        for watch in &mut watches {
            if watch.as_mut().poll(context).is_ready() {
                return Poll::Ready(());
            }
        }
        Poll::Pending
    }))
}

#[cfg(unix)]
fn install_operating_system_signal(signal: StopSignal) -> io::Result<StopWatch> {
    use tokio::signal::unix::{signal as install, SignalKind};

    let kind = match signal {
        StopSignal::Terminate => SignalKind::terminate(),
        StopSignal::Interrupt => SignalKind::interrupt(),
    };
    let mut stream = install(kind)?;
    Ok(Box::pin(async move {
        stream.recv().await;
    }))
}

#[cfg(windows)]
fn install_operating_system_signal(signal: StopSignal) -> io::Result<StopWatch> {
    let StopSignal::Interrupt = signal;
    let mut stream = tokio::signal::windows::ctrl_c()?;
    Ok(Box::pin(async move {
        stream.recv().await;
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESTRICTIVE_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'";

    #[test]
    fn restrictive_policy_bytes_are_unchanged() {
        assert_eq!(
            CspBuilder::restrictive().header_value(),
            HeaderValue::from_static(RESTRICTIVE_POLICY)
        );
    }

    #[test]
    fn deny_by_default_policy_names_only_its_directives() {
        assert_eq!(
            CspBuilder::deny_by_default().header_value(),
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'")
        );
        assert_eq!(
            CspBuilder::deny_by_default()
                .with_style_src(&["'self'"])
                .with_form_action(&["'self'"])
                .header_value(),
            HeaderValue::from_static(
                "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'"
            )
        );
    }

    #[test]
    fn form_action_extends_the_restrictive_policy_before_frame_ancestors() {
        assert_eq!(
            CspBuilder::restrictive()
                .with_form_action(&["'self'", "https://idp.example.test"])
                .header_value(),
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; form-action 'self' https://idp.example.test; frame-ancestors 'none'"
            )
        );
    }

    #[test]
    #[should_panic(expected = "a CSP source is one token")]
    fn csp_source_cannot_inject_a_directive() {
        let _ = CspBuilder::deny_by_default().with_form_action(&["'self'; script-src *"]);
    }

    #[test]
    #[should_panic(expected = "a CSP directive names at least one source")]
    fn csp_directive_cannot_be_set_empty() {
        let _ = CspBuilder::deny_by_default().with_style_src(&[]);
    }

    #[test]
    fn trace_identifier_has_one_canonical_wire_shape() {
        assert!(TraceId::parse("0123456789abcdef0123456789abcdef").is_ok());
        assert!(TraceId::parse("00000000000000000000000000000000").is_err());
        assert!(TraceId::parse("not-a-trace").is_err());
    }

    #[cfg(feature = "refusal-trace-id")]
    #[test]
    fn the_request_trace_id_is_the_one_a_refusal_line_takes() {
        use registry_platform_authcommon::{
            record_refusal, FailedCheck, RefusalNote, RefusalRecorder,
        };

        // Caller text never becomes a trace id, so it cannot reach a refusal
        // line through the macro's `trace_id` field.
        assert!(TraceId::parse("canary-request-value-7f3a").is_err());

        let recorder = RefusalRecorder::new("httpsec").unwrap();
        let trace = TraceContext::server_created();
        let note = RefusalNote::new(FailedCheck::Scope);
        record_refusal!(recorder, note, trace_id = &trace.trace_id);
        record_refusal!(recorder, note, trace_id = trace.trace_id.clone());
        record_refusal!(
            recorder,
            note,
            trace_id = TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap()
        );
        assert_eq!(recorder.counter().get(&["scope"]), Some(3));
    }

    #[test]
    fn version_zero_traceparent_rejects_non_lowercase_hex() {
        for value in [
            "00-0123456789abcdeF0123456789abcdef-0123456789abcdef-01",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdeF-01",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-0A",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("traceparent", HeaderValue::from_static(value));
            assert!(
                TraceContext::from_inbound(&headers).is_none(),
                "accepted non-lowercase traceparent {value}"
            );
        }
    }

    #[test]
    fn valid_traceparent_is_preserved_without_vendor_state() {
        let inbound = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-00";
        let mut request_headers = HeaderMap::new();
        request_headers.insert("traceparent", HeaderValue::from_static(inbound));

        let trace = TraceContext::from_headers(&request_headers);
        assert_eq!(trace.trace_id.as_str(), "0123456789abcdef0123456789abcdef");

        let mut response_headers = HeaderMap::new();
        trace.apply(&mut response_headers);
        let traceparent = response_headers
            .get("traceparent")
            .expect("server trace context is applied")
            .to_str()
            .expect("traceparent is ASCII");
        assert_eq!(traceparent, inbound);
    }

    #[test]
    fn invalid_traceparent_is_replaced_and_tracestate_is_never_echoed() {
        const CANARY: &str = "7tenant@vendor-system=caller-controlled-canary";
        let supplied_trace_id = "0123456789abcdef0123456789abcdeF";
        let mut request_headers = HeaderMap::new();
        request_headers.insert(
            "traceparent",
            HeaderValue::from_str(&format!("00-{supplied_trace_id}-0123456789abcdef-00"))
                .expect("test traceparent is an HTTP header value"),
        );
        request_headers.insert("tracestate", HeaderValue::from_static(CANARY));

        let trace = TraceContext::from_headers(&request_headers);
        assert_ne!(
            trace.trace_id.as_str(),
            supplied_trace_id.to_ascii_lowercase()
        );
        let mut response_headers = HeaderMap::new();
        response_headers.insert("tracestate", HeaderValue::from_static(CANARY));
        trace.apply(&mut response_headers);
        assert!(!response_headers.contains_key("tracestate"));
        assert!(response_headers.values().all(|value| {
            !value
                .to_str()
                .expect("response headers are ASCII")
                .contains("caller-controlled-canary")
        }));
    }

    #[test]
    fn duplicate_traceparent_is_replaced_with_server_context() {
        let supplied_trace_id = "0123456789abcdef0123456789abcdef";
        let mut request_headers = HeaderMap::new();
        request_headers.append(
            "traceparent",
            HeaderValue::from_static("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"),
        );
        request_headers.append(
            "traceparent",
            HeaderValue::from_static("00-0123456789abcdef0123456789abcdef-fedcba9876543210-01"),
        );

        let trace = TraceContext::from_headers(&request_headers);
        assert_ne!(trace.trace_id.as_str(), supplied_trace_id);
    }

    #[test]
    fn from_inbound_retains_valid_trace_span_and_flags_without_vendor_state() {
        const CANARY: &str = "7tenant@vendor-system=caller-controlled-canary";
        for (inbound, expected_trace_id) in [
            (
                "00-0123456789abcdef0123456789abcdef-fedcba9876543210-00",
                "0123456789abcdef0123456789abcdef",
            ),
            (
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-fe",
                "4bf92f3577b34da6a3ce929d0e0e4736",
            ),
            (
                "00-abcdef0123456789abcdef0123456789-0000000000000001-01",
                "abcdef0123456789abcdef0123456789",
            ),
        ] {
            let mut request_headers = HeaderMap::new();
            request_headers.insert("traceparent", HeaderValue::from_static(inbound));
            request_headers.insert("tracestate", HeaderValue::from_static(CANARY));

            let inbound_trace = TraceContext::from_inbound(&request_headers)
                .expect("valid v0 traceparent must parse");
            assert_eq!(inbound_trace.trace_id.as_str(), expected_trace_id);
            assert_eq!(TraceContext::from_headers(&request_headers), inbound_trace);

            let mut response_headers = HeaderMap::new();
            response_headers.insert("tracestate", HeaderValue::from_static(CANARY));
            inbound_trace.apply(&mut response_headers);
            assert_eq!(
                response_headers
                    .get("traceparent")
                    .expect("traceparent header is written")
                    .to_str()
                    .expect("traceparent is ASCII"),
                inbound
            );
            assert!(!response_headers.contains_key("tracestate"));
            assert!(response_headers.values().all(|value| {
                !value
                    .to_str()
                    .expect("response headers are ASCII")
                    .contains("caller-controlled-canary")
            }));
        }
    }

    #[test]
    fn from_inbound_returns_none_for_absent_duplicate_and_comma_joined_headers() {
        const FIRST: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
        const SECOND: &str = "00-fedcba9876543210fedcba9876543210-fedcba9876543210-00";

        let empty = HeaderMap::new();
        assert_eq!(TraceContext::from_inbound(&empty), None);
        let fallback_empty = TraceContext::from_headers(&empty);
        let mut response_headers = HeaderMap::new();
        fallback_empty.apply(&mut response_headers);
        assert_eq!(
            crate::response_trace_id(&response_headers),
            Ok(fallback_empty.trace_id)
        );

        let mut tracestate_only = HeaderMap::new();
        tracestate_only.insert("tracestate", HeaderValue::from_static("vendor=1"));
        assert_eq!(TraceContext::from_inbound(&tracestate_only), None);

        for (first, second) in [(FIRST, FIRST), (FIRST, SECOND), (FIRST, "malformed")] {
            let mut duplicate = HeaderMap::new();
            duplicate.append("traceparent", HeaderValue::from_static(first));
            duplicate.append("traceparent", HeaderValue::from_static(second));
            assert_eq!(TraceContext::from_inbound(&duplicate), None);
            let fallback = TraceContext::from_headers(&duplicate);
            assert_ne!(
                fallback.trace_id.as_str(),
                "0123456789abcdef0123456789abcdef"
            );
            assert_ne!(
                fallback.trace_id.as_str(),
                "fedcba9876543210fedcba9876543210"
            );
        }

        for combined in [format!("{FIRST}, {SECOND}"), format!("{FIRST},{FIRST}")] {
            let mut comma_joined = HeaderMap::new();
            comma_joined.insert(
                "traceparent",
                HeaderValue::from_str(&combined).expect("comma-joined header is ASCII"),
            );
            assert_eq!(TraceContext::from_inbound(&comma_joined), None);
            let fallback = TraceContext::from_headers(&comma_joined);
            assert_ne!(
                fallback.trace_id.as_str(),
                "0123456789abcdef0123456789abcdef"
            );
        }
    }

    #[test]
    fn from_inbound_rejects_malformed_non_ascii_zero_and_uppercase_values() {
        let invalid_ascii = [
            "",
            "not-a-traceparent",
            "00-00000000000000000000000000000000-0123456789abcdef-01",
            "00-0123456789abcdef0123456789abcdef-0000000000000000-01",
            "00-0123456789abcdeF0123456789abcdef-0123456789abcdef-01",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdeF-01",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-0A",
            "01-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
            "ff-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01-extra",
            " 00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01 ",
            "00-0123456789abcdef0123456789abcdeg-0123456789abcdef-01",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef00-01",
        ];
        for value in invalid_ascii {
            let mut headers = HeaderMap::new();
            headers.insert("traceparent", HeaderValue::from_static(value));
            assert_eq!(
                TraceContext::from_inbound(&headers),
                None,
                "accepted invalid traceparent {value:?}"
            );
            let fallback = TraceContext::from_headers(&headers);
            let mut response_headers = HeaderMap::new();
            fallback.apply(&mut response_headers);
            assert_eq!(
                crate::response_trace_id(&response_headers),
                Ok(fallback.trace_id)
            );
        }

        let invalid_bytes: [&[u8]; 2] = [
            b"00-0123456789abcdef0123456789abcdef-0123456789abcdef-0\xff",
            b"00-0123456789abcdef0123456789abcde\xc3\xa9-0123456789abcdef-01",
        ];
        for raw in invalid_bytes {
            let mut headers = HeaderMap::new();
            headers.insert(
                "traceparent",
                HeaderValue::from_bytes(raw).expect("non-ASCII test bytes build a HeaderValue"),
            );
            assert_eq!(TraceContext::from_inbound(&headers), None);
            let fallback = TraceContext::from_headers(&headers);
            let mut response_headers = HeaderMap::new();
            fallback.apply(&mut response_headers);
            assert_eq!(
                crate::response_trace_id(&response_headers),
                Ok(fallback.trace_id)
            );
        }
    }

    #[test]
    fn problem_response_uses_problem_json_content_type() {
        let response =
            Problem::new("about:blank", "Bad Request", StatusCode::BAD_REQUEST).into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
    }

    #[test]
    fn problem_response_serialises_type_title_status_and_detail() {
        let value = serde_json::to_value(
            Problem::new(
                "https://example.com/problems/test",
                "Test Error",
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .detail("something was wrong"),
        )
        .expect("problem serializes");

        assert_eq!(value["type"], "https://example.com/problems/test");
        assert_eq!(value["title"], "Test Error");
        assert_eq!(value["status"], 422);
        assert_eq!(value["detail"], "something was wrong");
    }

    #[test]
    fn request_body_limit_default_is_one_mebibyte() {
        assert_eq!(DEFAULT_REQUEST_BODY_LIMIT_BYTES, 1024 * 1024);
        let _layer = request_body_limit_default();
    }

    #[tokio::test]
    async fn security_headers_install_shared_baseline_without_overwriting_csp() {
        use tower::service_fn;
        use tower::ServiceExt;

        let service = security_headers_without_posture(CspBuilder::restrictive()).layer(
            service_fn(|_request: Request<Body>| async {
                let mut response = Response::new(Body::empty());
                response.headers_mut().insert(
                    HeaderName::from_static("content-security-policy"),
                    HeaderValue::from_static("default-src 'none'"),
                );
                Ok::<_, std::convert::Infallible>(response)
            }),
        );

        let response = service
            .oneshot(Request::new(Body::empty()))
            .await
            .expect("security header service responds");
        let headers = response.headers();
        assert_eq!(
            headers.get("content-security-policy"),
            Some(&HeaderValue::from_static("default-src 'none'"))
        );
        assert_eq!(
            headers.get("x-content-type-options"),
            Some(&HeaderValue::from_static("nosniff"))
        );
        assert_eq!(
            headers.get("referrer-policy"),
            Some(&HeaderValue::from_static("no-referrer"))
        );
        assert_eq!(
            headers.get("x-frame-options"),
            Some(&HeaderValue::from_static("DENY"))
        );
        assert_eq!(
            headers.get("permissions-policy"),
            Some(&HeaderValue::from_static(
                "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()"
            ))
        );
        assert_eq!(
            headers.get("cross-origin-opener-policy"),
            Some(&HeaderValue::from_static("same-origin"))
        );
        // HTTPSEC-01: HSTS is included in the default baseline.
        assert_eq!(
            headers.get("strict-transport-security"),
            Some(&HeaderValue::from_static(DEFAULT_HSTS_VALUE))
        );
    }

    // HTTPSEC-01: HSTS is present by default via security_headers().
    #[tokio::test]
    async fn security_headers_emits_hsts_by_default() {
        use tower::service_fn;
        use tower::ServiceExt;

        let service = security_headers_without_posture(CspBuilder::restrictive()).layer(
            service_fn(|_request: Request<Body>| async {
                Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
            }),
        );
        let response = service
            .oneshot(Request::new(Body::empty()))
            .await
            .expect("service responds");
        assert_eq!(
            response.headers().get("strict-transport-security"),
            Some(&HeaderValue::from_static(DEFAULT_HSTS_VALUE)),
            "HSTS must be present by default"
        );
    }

    // HTTPSEC-01: without_hsts() opts out of the HSTS header.
    #[tokio::test]
    async fn security_headers_without_hsts_omits_hsts_header() {
        use tower::service_fn;
        use tower::ServiceExt;

        let service = security_headers_without_posture(CspBuilder::restrictive())
            .without_hsts()
            .layer(service_fn(|_request: Request<Body>| async {
                Ok::<_, std::convert::Infallible>(Response::new(Body::empty()))
            }));
        let response = service
            .oneshot(Request::new(Body::empty()))
            .await
            .expect("service responds");
        assert!(
            response
                .headers()
                .get("strict-transport-security")
                .is_none(),
            "HSTS must be absent after without_hsts()"
        );
    }

    async fn mark_of<L>(layer: L, handler_mark: Option<&'static str>) -> Option<HeaderValue>
    where
        L: Layer<
            tower::util::BoxCloneService<Request<Body>, Response<Body>, std::convert::Infallible>,
        >,
        L::Service: Service<Request<Body>, Response = Response<Body>> + Send + 'static,
        <L::Service as Service<Request<Body>>>::Error: std::fmt::Debug,
        <L::Service as Service<Request<Body>>>::Future: Send + 'static,
    {
        use tower::ServiceExt;

        let inner = tower::service_fn(move |_request: Request<Body>| async move {
            let mut response = Response::new(Body::empty());
            if let Some(value) = handler_mark {
                response.headers_mut().insert(
                    HeaderName::from_static(registry_platform_posture::POSTURE_HEADER),
                    HeaderValue::from_static(value),
                );
            }
            Ok::<_, std::convert::Infallible>(response)
        });
        let response = layer
            .layer(tower::util::BoxCloneService::new(inner))
            .oneshot(Request::new(Body::empty()))
            .await
            .expect("service responds");
        response
            .headers()
            .get(registry_platform_posture::POSTURE_HEADER)
            .cloned()
    }

    #[tokio::test]
    async fn development_security_headers_set_the_mark_over_a_handler_value() {
        let layer = security_headers(CspBuilder::restrictive(), Posture::Development);
        assert_eq!(
            mark_of(layer.clone(), None).await,
            Some(HeaderValue::from_static("development"))
        );
        assert_eq!(
            mark_of(layer, Some("production")).await,
            Some(HeaderValue::from_static("development")),
            "the layer overwrites a value a handler set"
        );
    }

    #[tokio::test]
    async fn production_security_headers_set_no_mark_and_leave_handler_values() {
        let layer = security_headers(CspBuilder::restrictive(), Posture::Production);
        assert_eq!(mark_of(layer.clone(), None).await, None);
        assert_eq!(
            mark_of(layer, Some("handler")).await,
            Some(HeaderValue::from_static("handler")),
            "production neither adds nor strips the field"
        );
    }

    #[tokio::test]
    async fn transitional_security_headers_behave_as_production() {
        let layer = security_headers_without_posture(CspBuilder::restrictive());
        assert_eq!(mark_of(layer, None).await, None);
    }

    #[tokio::test]
    async fn development_posture_mark_sets_the_field_on_a_bare_service() {
        let layer = posture_mark(Posture::Development);
        assert_eq!(
            mark_of(layer.clone(), None).await,
            Some(HeaderValue::from_static("development"))
        );
        assert_eq!(
            mark_of(layer, Some("production")).await,
            Some(HeaderValue::from_static("development"))
        );
    }

    #[tokio::test]
    async fn production_posture_mark_sets_nothing() {
        let layer = posture_mark(Posture::Production);
        assert_eq!(mark_of(layer, None).await, None);
    }

    #[tokio::test]
    async fn development_posture_mark_applies_to_an_axum_router() {
        use tower::ServiceExt;

        let router = axum::Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .layer(posture_mark(Posture::Development));
        let response = router
            .oneshot(Request::new(Body::empty()))
            .await
            .expect("router responds");
        assert_eq!(
            response.headers().get("registry-posture"),
            Some(&HeaderValue::from_static("development"))
        );
    }

    #[test]
    fn conditional_corp_matches_cors_response() {
        let mut response = Response::new(());
        apply_conditional_corp(&mut response);
        assert_eq!(
            response
                .headers()
                .get("cross-origin-resource-policy")
                .unwrap(),
            "same-origin"
        );

        response.headers_mut().insert(
            "access-control-allow-origin",
            HeaderValue::from_static("https://example.test"),
        );
        apply_conditional_corp(&mut response);
        assert_eq!(
            response
                .headers()
                .get("cross-origin-resource-policy")
                .unwrap(),
            "cross-origin"
        );
    }

    // ----- shutdown_signal -----

    use std::io;

    fn pending_watch() -> StopWatch {
        Box::pin(std::future::pending())
    }

    #[test]
    fn a_signal_that_cannot_be_installed_is_an_error_not_a_silent_wait() {
        for failing in StopSignal::PLATFORM {
            let mut attempted = Vec::new();
            let result = shutdown_signal_with(|signal| {
                attempted.push(signal);
                if signal == failing {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "install refused",
                    ))
                } else {
                    Ok(pending_watch())
                }
            });
            let error = result
                .err()
                .unwrap_or_else(|| panic!("an install failure of {failing:?} must refuse startup"));
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(attempted.contains(&failing));
        }
    }

    #[test]
    fn every_platform_signal_is_installed_before_the_future_is_returned() {
        let mut installed = Vec::new();
        let _future = shutdown_signal_with(|signal| {
            installed.push(signal);
            Ok(pending_watch())
        })
        .expect("installs succeed");
        assert_eq!(installed, StopSignal::PLATFORM);
    }

    #[tokio::test]
    async fn the_future_resolves_when_either_installed_signal_fires() {
        for firing in StopSignal::PLATFORM {
            let future = shutdown_signal_with(|signal| {
                if signal == firing {
                    Ok(Box::pin(std::future::ready(())) as StopWatch)
                } else {
                    Ok(pending_watch())
                }
            })
            .expect("installs succeed");
            tokio::time::timeout(std::time::Duration::from_secs(5), future)
                .await
                .unwrap_or_else(|_| panic!("{firing:?} must resolve the future"));
        }
    }

    #[test]
    fn the_future_stays_pending_until_a_signal_arrives() {
        let future = shutdown_signal_with(|_| Ok(pending_watch())).expect("installs succeed");
        let mut future = Box::pin(future);
        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        assert!(future.as_mut().poll(&mut context).is_pending());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_operating_system_installer_resolves_on_sigterm() {
        let future = shutdown_signal().expect("handlers install");
        let status = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .expect("kill runs");
        assert!(status.success());
        tokio::time::timeout(std::time::Duration::from_secs(5), future)
            .await
            .expect("SIGTERM resolves the shutdown future");
    }

    // ----- normalize_framework_rejection -----

    fn plain(status: StatusCode, content_type: Option<&str>) -> Response<Body> {
        let mut builder = Response::builder().status(status);
        if let Some(content_type) = content_type {
            builder = builder.header(CONTENT_TYPE, content_type);
        }
        builder.body(Body::from("framework body")).unwrap()
    }

    fn replacement(rejection: FrameworkRejection) -> Response<Body> {
        Response::builder()
            .status(StatusCode::IM_A_TEAPOT)
            .header("x-rejection", format!("{rejection:?}"))
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn each_framework_rejection_status_is_replaced_by_its_kind() {
        for (status, kind) in [
            (StatusCode::BAD_REQUEST, FrameworkRejection::Invalid),
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                FrameworkRejection::BodyTooLarge,
            ),
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                FrameworkRejection::UnsupportedMediaType,
            ),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                FrameworkRejection::Unprocessable,
            ),
        ] {
            for content_type in [
                None,
                Some("text/plain; charset=utf-8"),
                Some("application/json"),
            ] {
                let out = normalize_framework_rejection(plain(status, content_type), replacement);
                assert_eq!(out.status(), StatusCode::IM_A_TEAPOT, "{status}");
                assert_eq!(out.headers()["x-rejection"], format!("{kind:?}"));
            }
        }
    }

    #[test]
    fn a_problem_response_is_kept_with_or_without_parameters() {
        for content_type in [
            "application/problem+json",
            "application/problem+json; charset=utf-8",
        ] {
            let out = normalize_framework_rejection(
                plain(StatusCode::BAD_REQUEST, Some(content_type)),
                |_| panic!("a problem response is not replaced"),
            );
            assert_eq!(out.status(), StatusCode::BAD_REQUEST);
            assert_eq!(out.headers()[CONTENT_TYPE], content_type);
        }
    }

    #[test]
    fn the_problem_media_type_match_is_exact_as_every_product_copy_had_it() {
        for content_type in ["Application/Problem+Json", " application/problem+json"] {
            let out = normalize_framework_rejection(
                plain(StatusCode::BAD_REQUEST, Some(content_type)),
                replacement,
            );
            assert_eq!(out.status(), StatusCode::IM_A_TEAPOT, "{content_type:?}");
        }
    }

    #[test]
    fn every_other_status_passes_through_untouched() {
        for status in [
            StatusCode::OK,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let out = normalize_framework_rejection(plain(status, None), |_| {
                panic!("{status} is not a framework rejection")
            });
            assert_eq!(out.status(), status);
        }
    }

    #[test]
    fn idempotency_key_accepts_bounded_visible_ascii_and_refuses_duplicates_or_spaces() {
        let headers = |values: &[&str]| {
            let mut map = HeaderMap::new();
            for value in values {
                map.append(
                    IDEMPOTENCY_KEY_HEADER,
                    HeaderValue::from_str(value).unwrap(),
                );
            }
            map
        };
        assert_eq!(
            extract_idempotency_key(&HeaderMap::new()),
            Err(IdempotencyKeyError::Missing)
        );
        assert_eq!(optional_idempotency_key(&HeaderMap::new()), Ok(None));
        assert_eq!(extract_idempotency_key(&headers(&["a"])), Ok("a"));
        let max = "k".repeat(MAXIMUM_IDEMPOTENCY_KEY_BYTES);
        assert_eq!(extract_idempotency_key(&headers(&[&max])), Ok(max.as_str()));
        assert_eq!(
            extract_idempotency_key(&headers(&["a,b;c=1"])),
            Ok("a,b;c=1")
        );
        assert_eq!(
            extract_idempotency_key(&headers(&[""])),
            Err(IdempotencyKeyError::Invalid)
        );
        let too_long = "k".repeat(MAXIMUM_IDEMPOTENCY_KEY_BYTES + 1);
        assert_eq!(
            extract_idempotency_key(&headers(&[&too_long])),
            Err(IdempotencyKeyError::Invalid)
        );
        assert_eq!(
            extract_idempotency_key(&headers(&["has space"])),
            Err(IdempotencyKeyError::Invalid)
        );
        assert_eq!(
            extract_idempotency_key(&headers(&["a", "a"])),
            Err(IdempotencyKeyError::Duplicate)
        );
        let mut non_utf8 = HeaderMap::new();
        non_utf8.insert(
            IDEMPOTENCY_KEY_HEADER,
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        assert_eq!(
            extract_idempotency_key(&non_utf8),
            Err(IdempotencyKeyError::Invalid)
        );
    }
}
