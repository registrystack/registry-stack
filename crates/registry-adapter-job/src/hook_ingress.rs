// SPDX-License-Identifier: Apache-2.0

//! Separate authenticated ingress for job hook triggers.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{any, get, MethodRouter};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use deadpool_postgres::{Object, Pool, Transaction};
use futures::StreamExt as _;
use registry_adapter_core::AdapterJob;
use registry_adapter_engine::job_sources::{HookSourceConfig, JobRuntimeConfig};
use registry_platform_authcommon::{record_refusal, FailedCheck, RefusalNote};
use registry_platform_config::{
    Posture, PostureReport, ProtectedSecret, SecretError, SecretResolver,
};
use registry_platform_crypto::mac::constant_time_eq;
use registry_platform_httputil::probe::{HEALTH_BODY, HEALTH_PATH, READY_PATH};
use registry_platform_metrics::ScrapeDeadline;
use registry_platform_ratelimit::token_bucket::{
    TokenBucketConfig, TokenBucketError, TokenBucketLimiter,
};
use zeroize::Zeroizing;

use crate::metrics::JobMetrics;
use crate::serve::ServeEnd;
use crate::store;
use crate::trigger::{HookAdmission, HookPassGate};

/// One authenticated hook body may carry at most 1 MiB. The bytes are streamed
/// to a discard sink, never assembled, parsed, persisted, or forwarded.
pub const MAX_HOOK_BODY_BYTES: usize = 1_048_576;
/// An authenticated sender has ten seconds to finish the bounded body discard.
pub const HOOK_BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Once shutdown starts, the host gives every accepted connection ten seconds
/// to drain before it cancels the ingress server and returns a closed fault.
pub const HOOK_SHUTDOWN_TIMEOUT: Duration = crate::serve::SHUTDOWN_TIMEOUT;
const MAX_BASIC_USERNAME_BYTES: usize = 256;
const MAX_BASIC_PASSWORD_BYTES: usize = 4_096;
const MAX_BASIC_PAYLOAD_BYTES: usize = 6_000;
const READINESS_TIMEOUT: Duration = Duration::from_secs(2);
// Leave time to receive cancellation and finish the rollback before replying.
const READINESS_READ_BUDGET: Duration = Duration::from_millis(1800);

/// One closed, value-free hook-ingress startup or serving failure.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum HookIngressError {
    /// An authored hook trigger lacks its `path` or its `binding`.
    #[error("adapter.job.hook-configuration-trigger")]
    TriggerIncomplete,
    /// The job authors hooks but the runtime has no `hookIngress`.
    #[error("adapter.job.hook-configuration-ingress-missing")]
    IngressMissing,
    /// The runtime has a `hookIngress` but the job authors no hook.
    #[error("adapter.job.hook-configuration-ingress-unused")]
    IngressUnused,
    /// The authored hook bindings and the runtime `hookIngress` sources are
    /// not the same set.
    #[error("adapter.job.hook-configuration-binding")]
    BindingMismatch,
    /// Two authored hooks serve the same path.
    #[error("adapter.job.hook-configuration-path")]
    PathRepeated,
    /// The detail names the source, the runtime member, the secret reference
    /// and a closed cause with the fix; it never carries a secret value.
    #[error("adapter.job.hook-credential: {0}")]
    Credential(String),
    #[error("adapter.job.hook-rate-limit")]
    RateLimit,
    #[error("adapter.job.hook-bind")]
    Bind,
    #[error("adapter.job.hook-serve")]
    Serve,
    #[error("adapter.job.hook-shutdown-timeout")]
    ShutdownTimeout,
}

/// Check the exact authored-hook to runtime-source correspondence without
/// resolving a secret or opening a socket. `adapter-job check` uses this path.
pub fn validate_hook_runtime(
    job: &AdapterJob,
    runtime: &JobRuntimeConfig,
) -> Result<(), HookIngressError> {
    let authored = job
        .triggers
        .iter()
        .filter(|trigger| trigger.kind == "hook")
        .map(|trigger| {
            let path = trigger
                .path
                .as_deref()
                .ok_or(HookIngressError::TriggerIncomplete)?;
            let binding = trigger
                .binding
                .as_ref()
                .ok_or(HookIngressError::TriggerIncomplete)?;
            Ok((path, binding))
        })
        .collect::<Result<Vec<_>, HookIngressError>>()?;
    match (authored.is_empty(), runtime.hook_ingress.as_ref()) {
        (true, None) => return Ok(()),
        (true, Some(_)) => return Err(HookIngressError::IngressUnused),
        (false, None) => return Err(HookIngressError::IngressMissing),
        (false, Some(_)) => {}
    }
    let ingress = runtime
        .hook_ingress
        .as_ref()
        .ok_or(HookIngressError::IngressMissing)?;
    let authored_bindings = authored
        .iter()
        .map(|(_, binding)| (*binding).clone())
        .collect::<BTreeSet<_>>();
    let configured_bindings = ingress.sources.keys().cloned().collect::<BTreeSet<_>>();
    if authored_bindings != configured_bindings {
        return Err(HookIngressError::BindingMismatch);
    }
    Ok(())
}

/// Resolve immutable Basic credentials and rate limiters without opening the
/// hook socket. Absence is the default-off host behavior.
pub fn activate(
    job: &AdapterJob,
    runtime: &JobRuntimeConfig,
    resolver: &SecretResolver,
    gate: Arc<HookPassGate>,
    metrics: Arc<JobMetrics>,
) -> Result<Option<HookIngressPlan>, HookIngressError> {
    validate_hook_runtime(job, runtime)?;
    let Some(ingress) = runtime.hook_ingress.as_ref() else {
        return Ok(None);
    };
    let mut sources = BTreeMap::new();
    for trigger in job.triggers.iter().filter(|trigger| trigger.kind == "hook") {
        let path = trigger
            .path
            .as_ref()
            .ok_or(HookIngressError::TriggerIncomplete)?;
        let binding = trigger
            .binding
            .as_ref()
            .ok_or(HookIngressError::TriggerIncomplete)?;
        let config = ingress
            .sources
            .get(binding)
            .ok_or(HookIngressError::BindingMismatch)?;
        let source = HookSource {
            credential: BasicCredential::resolve(binding, config, resolver)?,
            limiter: TokenBucketLimiter::new(TokenBucketConfig {
                requests_per_minute: u32::try_from(config.requests_per_minute.get())
                    .map_err(|_| HookIngressError::RateLimit)?,
                burst: u32::try_from(config.burst.get())
                    .map_err(|_| HookIngressError::RateLimit)?,
            })
            .map_err(|_| HookIngressError::RateLimit)?,
        };
        if sources.insert(path.clone(), Arc::new(source)).is_some() {
            return Err(HookIngressError::PathRepeated);
        }
    }
    Ok(Some(HookIngressPlan {
        bind: ingress.listener.bind.socket_addr(),
        posture: runtime.posture.posture(),
        state: IngressState {
            sources: Arc::new(sources),
            gate,
            metrics,
        },
    }))
}

/// Resolve every hook credential and rate limiter without opening the socket,
/// so `check` and the loop start-up refuse a broken credential with its named
/// cause instead of the first sender seeing a bare 401.
pub fn preflight(
    job: &AdapterJob,
    runtime: &JobRuntimeConfig,
    resolver: &SecretResolver,
) -> Result<(), HookIngressError> {
    activate(
        job,
        runtime,
        resolver,
        Arc::new(HookPassGate::default()),
        Arc::new(JobMetrics::default()),
    )
    .map(|_| ())
}

/// An activated hook ingress whose secrets are captured but whose socket is
/// not open yet.
pub struct HookIngressPlan {
    posture: registry_platform_config::Posture,
    bind: SocketAddr,
    state: IngressState,
}

/// The live pass loop and the local store the hook wakes it to use.
pub struct HookReadiness {
    pool: Pool,
    job_id: String,
    posture: Posture,
    body: serde_json::Map<String, serde_json::Value>,
    loop_running: Arc<AtomicBool>,
    shutdown: tokio::sync::watch::Receiver<bool>,
}

impl HookReadiness {
    pub fn new(
        pool: Pool,
        job_id: String,
        posture: &PostureReport,
        loop_running: Arc<AtomicBool>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Self {
        Self {
            pool,
            job_id,
            posture: posture.posture(),
            body: posture.ready_member(),
            loop_running,
            shutdown,
        }
    }

    fn running(&self) -> bool {
        self.loop_running.load(Ordering::Acquire) && !*self.shutdown.borrow()
    }

    async fn store_ready(&self) -> bool {
        let start = Instant::now();
        let deadline = tokio::time::Instant::from_std(start + READINESS_TIMEOUT);
        let budget = ScrapeDeadline::with_budget(start, READINESS_READ_BUDGET);
        let Ok(Ok(mut client)) = tokio::time::timeout_at(deadline, self.pool.get()).await else {
            return false;
        };
        match tokio::time::timeout_at(deadline, self.check_store(&mut client, budget)).await {
            Ok(Ok(ready)) => ready,
            _ => {
                // A transaction that could not finish must not return to the serving pool.
                drop(Object::take(client));
                false
            }
        }
    }

    async fn check_store(
        &self,
        client: &mut Object,
        budget: ScrapeDeadline,
    ) -> Result<bool, tokio_postgres::Error> {
        let transaction = client.build_transaction().read_only(true).start().await?;
        let ready = set_statement_budget(&transaction, budget).await?
            && store::runtime_privileges_held(&transaction)
                .await
                .unwrap_or(false)
            && set_statement_budget(&transaction, budget).await?
            && store::schema_current(&transaction).await.is_ok()
            && set_statement_budget(&transaction, budget).await?
            && store::check_posture(&transaction, &self.job_id, self.posture)
                .await
                .is_ok();
        transaction.rollback().await?;
        Ok(ready)
    }

    async fn response(&self) -> Response<Body> {
        if self.running() {
            let ready = self.store_ready().await;
            if ready && self.running() {
                let mut body = self.body.clone();
                body.insert("status".to_owned(), serde_json::json!("ready"));
                return no_store(Json(body).into_response());
            }
        }
        probe_response(StatusCode::SERVICE_UNAVAILABLE, r#"{"status":"not-ready"}"#)
    }
}

async fn set_statement_budget(
    transaction: &Transaction<'_>,
    budget: ScrapeDeadline,
) -> Result<bool, tokio_postgres::Error> {
    let Some(milliseconds) = budget.statement_timeout_milliseconds() else {
        return Ok(false);
    };
    transaction
        .batch_execute(&format!("SET LOCAL statement_timeout = {milliseconds}"))
        .await?;
    Ok(true)
}

impl HookIngressPlan {
    /// Bind the configured loopback listener before the pass loop starts.
    pub async fn bind(
        self,
        readiness: HookReadiness,
    ) -> Result<HookIngressServer, HookIngressError> {
        let listener = tokio::net::TcpListener::bind(self.bind)
            .await
            .map_err(|_| HookIngressError::Bind)?;
        let loop_running = Arc::clone(&readiness.loop_running);
        let readiness = Arc::new(readiness);
        let health = get(|| async { probe_response(StatusCode::OK, HEALTH_BODY) });
        let ready = get(move || {
            let readiness = Arc::clone(&readiness);
            async move { readiness.response().await }
        });
        let router = Router::new()
            .route(HEALTH_PATH, self.probe_methods(HEALTH_PATH, health))
            .route(READY_PATH, self.probe_methods(READY_PATH, ready))
            .fallback(any(receive_hook))
            .with_state(self.state)
            .layer(registry_platform_httpsec::refusal_detail::name_failed_check(self.posture))
            .layer(registry_platform_httpsec::posture_mark(self.posture));
        Ok(HookIngressServer {
            listener,
            router,
            loop_running,
        })
    }

    fn probe_methods(
        &self,
        path: &str,
        probe: MethodRouter<IngressState>,
    ) -> MethodRouter<IngressState> {
        if self.state.sources.contains_key(path) {
            // A probe shares this path with an authored hook. Keep POST and
            // the hook's method refusal on their original dispatcher.
            probe.post(receive_hook).merge(any(receive_hook))
        } else {
            probe.fallback(probe_refusal)
        }
    }
}

fn no_store(mut response: Response<Body>) -> Response<Body> {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn probe_response(status: StatusCode, body: &'static str) -> Response<Body> {
    let mut response = (status, body).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    no_store(response)
}

async fn probe_refusal() -> Response<Body> {
    let mut response = no_store(StatusCode::METHOD_NOT_ALLOWED.into_response());
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET"));
    response
}

/// One bound hook-ingress server.
pub struct HookIngressServer {
    listener: tokio::net::TcpListener,
    router: Router,
    loop_running: Arc<AtomicBool>,
}

impl HookIngressServer {
    /// The actual address, including an ephemeral development port when the
    /// listener was configured with port zero.
    pub fn local_addr(&self) -> Result<SocketAddr, HookIngressError> {
        self.listener
            .local_addr()
            .map_err(|_| HookIngressError::Bind)
    }

    /// Serve until the host asks every companion task to shut down.
    pub async fn serve(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), HookIngressError> {
        self.serve_with_shutdown_timeout(shutdown, HOOK_SHUTDOWN_TIMEOUT)
            .await
    }

    async fn serve_with_shutdown_timeout(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
        shutdown_timeout: Duration,
    ) -> Result<(), HookIngressError> {
        let loop_running = self.loop_running;
        crate::serve::serve_with_shutdown_timeout(
            self.listener,
            self.router,
            async move {
                shutdown.await;
                loop_running.store(false, Ordering::Release);
            },
            shutdown_timeout,
        )
        .await
        .map_err(|end| match end {
            ServeEnd::Serve => HookIngressError::Serve,
            ServeEnd::ShutdownTimeout => HookIngressError::ShutdownTimeout,
        })
    }
}

const TRAILING_NEWLINE: &str = "the value ends with a newline, so the sender's credential would never match it; rewrite the secret without one, for example printf '%s' VALUE > FILE";

fn resolve_member(
    source: &str,
    member: &str,
    reference: &str,
    resolver: &SecretResolver,
) -> Result<ProtectedSecret, HookIngressError> {
    resolver.resolve(reference).map_err(|error| {
        let cause = match error {
            SecretError::Unavailable if reference.starts_with("secret:env/") => {
                "the environment variable is not set"
            }
            SecretError::Unavailable => "the secret file is missing",
            SecretError::UnsafeFile(check) => check.suggested_action(),
            SecretError::UnsafePublicDocument(check) => check.public_suggested_action(),
            SecretError::PrivateKeyInPublicDocument => error.suggested_action(),
            SecretError::Read => "the secret file could not be read",
            SecretError::InvalidValue => "the secret is empty or contains a NUL byte",
            SecretError::ProviderDisabled => {
                "the reference uses a secret provider that the runtime does not enable"
            }
            SecretError::InvalidReference | SecretError::InvalidProviderConfiguration => {
                "the secret reference or provider configuration is invalid"
            }
        };
        credential_refusal(source, member, reference, cause)
    })
}

fn credential_refusal(
    source: &str,
    member: &str,
    reference: &str,
    cause: &str,
) -> HookIngressError {
    HookIngressError::Credential(format!(
        "hookIngress.sources.{source}.{member} ({reference}): {cause}"
    ))
}

struct BasicCredential {
    username: ProtectedSecret,
    password: ProtectedSecret,
}

impl std::fmt::Debug for BasicCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BasicCredential([REDACTED])")
    }
}

impl BasicCredential {
    fn resolve(
        source: &str,
        config: &HookSourceConfig,
        resolver: &SecretResolver,
    ) -> Result<Self, HookIngressError> {
        let username = resolve_member(
            source,
            "usernameRef",
            config.username_ref.as_str(),
            resolver,
        )?;
        let password = resolve_member(
            source,
            "passwordRef",
            config.password_ref.as_str(),
            resolver,
        )?;
        let refuse = |member: &str, reference: &str, cause: &str| {
            Err(credential_refusal(source, member, reference, cause))
        };
        if username.len() > MAX_BASIC_USERNAME_BYTES {
            return refuse(
                "usernameRef",
                config.username_ref.as_str(),
                "the username is longer than 256 bytes",
            );
        }
        if username.expose_secret().last() == Some(&b'\n') {
            return refuse(
                "usernameRef",
                config.username_ref.as_str(),
                TRAILING_NEWLINE,
            );
        }
        if username
            .expose_secret()
            .iter()
            .any(|byte| *byte == b':' || byte.is_ascii_control())
        {
            return refuse(
                "usernameRef",
                config.username_ref.as_str(),
                "the username contains ':' or a control character, which Basic authentication cannot carry",
            );
        }
        if password.expose_secret().last() == Some(&b'\n') {
            return refuse(
                "passwordRef",
                config.password_ref.as_str(),
                TRAILING_NEWLINE,
            );
        }
        if password.len() > MAX_BASIC_PASSWORD_BYTES {
            return refuse(
                "passwordRef",
                config.password_ref.as_str(),
                "the password is longer than 4096 bytes",
            );
        }
        Ok(Self { username, password })
    }

    /// `Ok` for the exact canonical pair, else the check that refused it.
    fn authenticates(&self, authorization: &[u8]) -> Result<(), FailedCheck> {
        let malformed = FailedCheck::CredentialMalformed;
        if authorization.len() > MAX_BASIC_PAYLOAD_BYTES + 6 {
            return Err(malformed);
        }
        let Some((scheme, payload)) = split_once(authorization, b' ') else {
            return Err(malformed);
        };
        if !scheme.eq_ignore_ascii_case(b"Basic") {
            return Err(FailedCheck::CredentialMissing);
        }
        if payload.is_empty()
            || payload.iter().any(u8::is_ascii_whitespace)
            || payload.len() > MAX_BASIC_PAYLOAD_BYTES
        {
            return Err(malformed);
        }
        let Ok(mut decoded) = STANDARD.decode(payload).map(Zeroizing::new) else {
            return Err(malformed);
        };
        let canonical = Zeroizing::new(STANDARD.encode(decoded.as_slice()));
        if canonical.as_bytes() != payload {
            return Err(malformed);
        }
        let Some(colon) = decoded.iter().position(|byte| *byte == b':') else {
            return Err(malformed);
        };
        let password = Zeroizing::new(decoded.split_off(colon + 1));
        decoded.truncate(colon);
        let username_matches = constant_time_eq(decoded.as_slice(), self.username.expose_secret());
        let password_matches = constant_time_eq(password.as_slice(), self.password.expose_secret());
        if username_matches & password_matches {
            Ok(())
        } else {
            Err(FailedCheck::SharedSecret)
        }
    }
}

fn split_once(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|byte| *byte == separator)?;
    Some((&bytes[..at], &bytes[at + 1..]))
}

struct HookSource {
    credential: BasicCredential,
    limiter: TokenBucketLimiter,
}

#[derive(Clone)]
struct IngressState {
    sources: Arc<BTreeMap<String, Arc<HookSource>>>,
    gate: Arc<HookPassGate>,
    metrics: Arc<JobMetrics>,
}

async fn receive_hook(State(state): State<IngressState>, request: Request<Body>) -> Response<Body> {
    receive_hook_until(
        State(state),
        request,
        tokio::time::sleep(HOOK_BODY_READ_TIMEOUT),
    )
    .await
}

/// Answer one hook request and count a refusal under its closed reason.
async fn receive_hook_until(
    State(state): State<IngressState>,
    request: Request<Body>,
    body_deadline: impl Future<Output = ()>,
) -> Response<Body> {
    let metrics = Arc::clone(&state.metrics);
    let answer = answer_hook(State(state), request, body_deadline).await;
    if let Some(reason) = refusal_reason(answer.status()) {
        metrics.record_hook_refusal(reason);
    }
    if let Some(note) = answer.extensions().get::<RefusalNote>() {
        record_refusal!(metrics.refusals(), *note);
    }
    answer
}

/// The refusal reason a response status stands for, or `None` for an
/// accepted hook. Each status is produced by exactly one refusal.
fn refusal_reason(status: StatusCode) -> Option<&'static str> {
    match status {
        StatusCode::NOT_FOUND => Some("not-found"),
        StatusCode::METHOD_NOT_ALLOWED => Some("method"),
        StatusCode::UNAUTHORIZED => Some("unauthenticated"),
        StatusCode::TOO_MANY_REQUESTS => Some("rate-limited"),
        StatusCode::SERVICE_UNAVAILABLE => Some("unavailable"),
        StatusCode::REQUEST_TIMEOUT => Some("body-timeout"),
        StatusCode::PAYLOAD_TOO_LARGE => Some("body-too-large"),
        StatusCode::BAD_REQUEST => Some("body-unreadable"),
        _ => None,
    }
}

async fn answer_hook(
    State(state): State<IngressState>,
    request: Request<Body>,
    body_deadline: impl Future<Output = ()>,
) -> Response<Body> {
    let Some(source) = state.sources.get(request.uri().path()).cloned() else {
        return response(StatusCode::NOT_FOUND, "adapter.job.hook-not-found", None);
    };
    if request.method() != Method::POST {
        return response(
            StatusCode::METHOD_NOT_ALLOWED,
            "adapter.job.hook-method",
            None,
        );
    }
    if let Err(check) = authenticated(request.headers(), &source.credential) {
        return refusal(
            StatusCode::UNAUTHORIZED,
            "adapter.job.hook-unauthenticated",
            check,
        );
    }
    let retry_after = match source.limiter.check("source", 1).await {
        Ok(()) => None,
        Err(TokenBucketError::Exceeded { retry_after }) => Some(retry_after),
        Err(
            TokenBucketError::Configuration
            | TokenBucketError::Capacity
            | TokenBucketError::CostExceedsBurst,
        ) => {
            return response(
                StatusCode::SERVICE_UNAVAILABLE,
                "adapter.job.hook-unavailable",
                None,
            )
        }
    };
    if let Some(retry_after) = retry_after {
        return noted(
            response(
                StatusCode::TOO_MANY_REQUESTS,
                "adapter.job.hook-rate-limited",
                Some(retry_after.as_secs_f64().ceil().max(1.0) as u64),
            ),
            FailedCheck::RateLimit,
        );
    }
    let discarded = tokio::select! {
        biased;
        result = discard_body(request.into_body()) => Some(result),
        () = body_deadline => None,
    };
    match discarded {
        None => {
            return response(
                StatusCode::REQUEST_TIMEOUT,
                "adapter.job.hook-body-timeout",
                None,
            )
        }
        Some(Ok(_)) => {}
        Some(Err(HookRefusal::BodyTooLarge)) => {
            return response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "adapter.job.hook-body-too-large",
                None,
            )
        }
        Some(Err(HookRefusal::BodyUnreadable)) => {
            return response(
                StatusCode::BAD_REQUEST,
                "adapter.job.hook-body-unreadable",
                None,
            )
        }
    }
    match state.gate.handle_hook() {
        HookAdmission::Started => response(StatusCode::ACCEPTED, "started", None),
        HookAdmission::Joined => response(StatusCode::ACCEPTED, "joined", None),
    }
}

fn authenticated(headers: &HeaderMap, credential: &BasicCredential) -> Result<(), FailedCheck> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(FailedCheck::CredentialMissing);
    };
    if values.next().is_some() {
        return Err(FailedCheck::CredentialMalformed);
    }
    credential.authenticates(value.as_bytes())
}

/// Mark a response as the refusal of `check`, for the ingress to record.
fn noted(mut response: Response<Body>, check: FailedCheck) -> Response<Body> {
    response.extensions_mut().insert(RefusalNote::new(check));
    response
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HookRefusal {
    BodyTooLarge,
    BodyUnreadable,
}

async fn discard_body(body: Body) -> Result<usize, HookRefusal> {
    let mut stream = body.into_data_stream();
    let mut total = 0_usize;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| HookRefusal::BodyUnreadable)?;
        total = total
            .checked_add(chunk.len())
            .ok_or(HookRefusal::BodyTooLarge)?;
        if total > MAX_HOOK_BODY_BYTES {
            return Err(HookRefusal::BodyTooLarge);
        }
    }
    Ok(total)
}

/// A refused caller's answer, carrying the check that refused it. Every 401
/// or 403 is built here.
fn refusal(status: StatusCode, code: &'static str, check: FailedCheck) -> Response<Body> {
    noted(answer(status, code, None), check)
}

/// An answer that is not a refusal of the caller. A refusal status that
/// arrives here has no check to count, which a debug build refuses outright
/// and a release build logs.
fn response(status: StatusCode, code: &'static str, retry_after: Option<u64>) -> Response<Body> {
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        debug_assert!(false, "a refusal was built without its failed check");
        tracing::error!(
            status = status.as_u16(),
            code,
            "a refusal was answered without its failed check"
        );
    }
    answer(status, code, retry_after)
}

fn answer(status: StatusCode, code: &'static str, retry_after: Option<u64>) -> Response<Body> {
    let body = match code {
        "started" => r#"{"status":"started"}"#,
        "joined" => r#"{"status":"joined"}"#,
        "adapter.job.hook-not-found" => r#"{"code":"adapter.job.hook-not-found"}"#,
        "adapter.job.hook-method" => r#"{"code":"adapter.job.hook-method"}"#,
        "adapter.job.hook-unauthenticated" => r#"{"code":"adapter.job.hook-unauthenticated"}"#,
        "adapter.job.hook-rate-limited" => r#"{"code":"adapter.job.hook-rate-limited"}"#,
        "adapter.job.hook-body-too-large" => r#"{"code":"adapter.job.hook-body-too-large"}"#,
        "adapter.job.hook-body-unreadable" => r#"{"code":"adapter.job.hook-body-unreadable"}"#,
        "adapter.job.hook-body-timeout" => r#"{"code":"adapter.job.hook-body-timeout"}"#,
        _ => r#"{"code":"adapter.job.hook-unavailable"}"#,
    };
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"adapter-job-hook\", charset=\"UTF-8\""),
        );
    }
    if let Some(seconds) = retry_after {
        let value = HeaderValue::from_str(&seconds.to_string())
            .expect("an unsigned decimal is a valid HTTP header value");
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use registry_platform_config::{SecretProvider, SecretResolver};
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "a refusal was built without its failed check")]
    fn an_unauthorized_answer_without_its_check_is_not_built() {
        let _ = response(
            StatusCode::UNAUTHORIZED,
            "adapter.job.hook-unauthenticated",
            None,
        );
    }

    #[test]
    fn an_unauthorized_answer_carries_its_check_and_challenge() {
        let answer = refusal(
            StatusCode::UNAUTHORIZED,
            "adapter.job.hook-unauthenticated",
            FailedCheck::SharedSecret,
        );
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        assert!(answer.headers().contains_key(WWW_AUTHENTICATE));
        assert!(answer.extensions().get::<RefusalNote>().is_some());
    }

    async fn test_server(
        path: &str,
        burst: u32,
    ) -> (
        SocketAddr,
        Arc<HookPassGate>,
        tokio::task::JoinHandle<Result<(), std::io::Error>>,
    ) {
        let (_root, resolver) = secret_resolver();
        let source = Arc::new(HookSource {
            credential: BasicCredential::resolve("kobo-submissions", &source_config(), &resolver)
                .expect("the credential resolves"),
            limiter: TokenBucketLimiter::new(TokenBucketConfig {
                requests_per_minute: 60,
                burst,
            })
            .expect("a bounded rate limit"),
        });
        let gate = Arc::new(HookPassGate::default());
        let state = IngressState {
            sources: Arc::new(BTreeMap::from([(path.to_string(), source)])),
            gate: Arc::clone(&gate),
            metrics: Arc::new(JobMetrics::default()),
        };
        let router = Router::new().fallback(any(receive_hook)).with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback test listener");
        let address = listener.local_addr().expect("the bound address");
        let task = tokio::spawn(async move { axum::serve(listener, router).await });
        (address, gate, task)
    }

    fn basic_header(password: &str) -> String {
        format!(
            "Basic {}",
            STANDARD.encode(format!("kobo-webhook:{password}"))
        )
    }

    fn secret_resolver() -> (tempfile::TempDir, SecretResolver) {
        let root = tempfile::tempdir().expect("a secret root");
        for (name, value) in [
            ("username", b"kobo-webhook".as_slice()),
            ("password", b"correct horse battery staple".as_slice()),
        ] {
            let path = root.path().join(name);
            std::fs::write(&path, value).expect("write a synthetic secret");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("confine the synthetic secret");
        }
        let resolver =
            SecretResolver::new([SecretProvider::File], root.path()).expect("a file-only resolver");
        (root, resolver)
    }

    fn source_config() -> registry_adapter_engine::job_sources::HookSourceConfig {
        serde_json::from_value(serde_json::json!({
            "usernameRef": "secret:file/username",
            "passwordRef": "secret:file/password",
            "requestsPerMinute": 60,
            "burst": 2
        }))
        .expect("a hook source config")
    }

    fn hook_example() -> (AdapterJob, JobRuntimeConfig) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/examples/kobotoolbox-job");
        let (job, _bytes) = registry_adapter_engine::load::read_artifact::<AdapterJob>(
            &root.join("job.hook.yaml"),
            registry_adapter_core::ADAPTER_JOB_KIND,
            registry_adapter_core::ADAPTER_JOB_API_VERSION,
        )
        .expect("the maintained hook job reads");
        let runtime = JobRuntimeConfig::load(&root.join("job-runtime.hook.example.yaml"))
            .expect("the maintained hook runtime reads");
        (job, runtime)
    }

    fn hook_trigger(index: usize, job: &mut AdapterJob) -> &mut registry_adapter_core::JobTrigger {
        job.triggers
            .iter_mut()
            .filter(|trigger| trigger.kind == "hook")
            .nth(index)
            .expect("the example declares the hook trigger")
    }

    /// Each way the authored hooks and the runtime hookIngress disagree
    /// refuses under its own closed code.
    #[test]
    fn each_hook_configuration_disagreement_has_its_own_code() {
        let (job, runtime) = hook_example();
        assert_eq!(validate_hook_runtime(&job, &runtime), Ok(()));

        let mut without_ingress = hook_example().1;
        without_ingress.hook_ingress = None;
        assert_eq!(
            validate_hook_runtime(&job, &without_ingress),
            Err(HookIngressError::IngressMissing)
        );

        let (mut without_hooks, runtime) = hook_example();
        without_hooks
            .triggers
            .retain(|trigger| trigger.kind != "hook");
        assert_eq!(
            validate_hook_runtime(&without_hooks, &runtime),
            Err(HookIngressError::IngressUnused)
        );

        let (mut pathless, runtime) = hook_example();
        hook_trigger(0, &mut pathless).path = None;
        assert_eq!(
            validate_hook_runtime(&pathless, &runtime),
            Err(HookIngressError::TriggerIncomplete)
        );
        let (mut unbound, runtime) = hook_example();
        hook_trigger(0, &mut unbound).binding = None;
        assert_eq!(
            validate_hook_runtime(&unbound, &runtime),
            Err(HookIngressError::TriggerIncomplete)
        );

        let (mut renamed, runtime) = hook_example();
        hook_trigger(0, &mut renamed).binding = Some("another-source".parse().expect("a local id"));
        assert_eq!(
            validate_hook_runtime(&renamed, &runtime),
            Err(HookIngressError::BindingMismatch)
        );
    }

    #[test]
    fn two_hooks_on_one_path_refuse_under_the_path_code() {
        let (mut job, mut runtime) = hook_example();
        let mut second = hook_trigger(0, &mut job).clone();
        second.binding = Some("second-source".parse().expect("a local id"));
        job.triggers.push(second);
        let ingress = runtime.hook_ingress.as_mut().expect("the example hooks");
        for config in ingress.sources.values_mut() {
            *config = source_config();
        }
        ingress.sources.insert(
            "second-source".parse().expect("a local id"),
            source_config(),
        );
        let (_root, resolver) = secret_resolver();
        assert_eq!(
            activate(
                &job,
                &runtime,
                &resolver,
                Arc::new(HookPassGate::default()),
                Arc::new(JobMetrics::default()),
            )
            .err(),
            Some(HookIngressError::PathRepeated)
        );
    }

    #[test]
    fn the_hook_configuration_codes_are_closed_and_value_free() {
        for (error, code) in [
            (
                HookIngressError::TriggerIncomplete,
                "adapter.job.hook-configuration-trigger",
            ),
            (
                HookIngressError::IngressMissing,
                "adapter.job.hook-configuration-ingress-missing",
            ),
            (
                HookIngressError::IngressUnused,
                "adapter.job.hook-configuration-ingress-unused",
            ),
            (
                HookIngressError::BindingMismatch,
                "adapter.job.hook-configuration-binding",
            ),
            (
                HookIngressError::PathRepeated,
                "adapter.job.hook-configuration-path",
            ),
        ] {
            assert_eq!(error.to_string(), code);
        }
    }

    #[test]
    fn basic_authentication_accepts_only_the_exact_canonical_pair() {
        let (_root, resolver) = secret_resolver();
        let credential = BasicCredential::resolve("kobo-submissions", &source_config(), &resolver)
            .expect("the credential resolves");
        let exact = format!(
            "Basic {}",
            STANDARD.encode(b"kobo-webhook:correct horse battery staple")
        );
        assert_eq!(credential.authenticates(exact.as_bytes()), Ok(()));
        for refused in [
            String::new(),
            "Bearer token".to_string(),
            "Basic !!!".to_string(),
            format!("Basic {}", STANDARD.encode(b"kobo-webhook:wrong")),
            format!(
                "Basic {}",
                STANDARD.encode(b"wrong:correct horse battery staple")
            ),
        ] {
            assert!(
                credential.authenticates(refused.as_bytes()).is_err(),
                "{refused:?}"
            );
        }
        assert_eq!(format!("{credential:?}"), "BasicCredential([REDACTED])");
    }

    #[test]
    fn basic_credential_resolution_refuses_ambiguous_or_overbound_values() {
        let root = tempfile::tempdir().expect("a secret root");
        for (username, password) in [
            (b"name:with-colon".to_vec(), b"password".to_vec()),
            (b"name".to_vec(), vec![b'p'; MAX_BASIC_PASSWORD_BYTES + 1]),
        ] {
            for (name, value) in [
                ("username", username.as_slice()),
                ("password", password.as_slice()),
            ] {
                let path = root.path().join(name);
                std::fs::write(&path, value).expect("write a synthetic secret");
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .expect("confine the synthetic secret");
            }
            let resolver = SecretResolver::new([SecretProvider::File], root.path())
                .expect("a file-only resolver");
            assert!(
                BasicCredential::resolve("kobo-submissions", &source_config(), &resolver).is_err()
            );
        }
    }

    fn refusal_for(files: &[(&str, &[u8], u32)]) -> String {
        let root = tempfile::tempdir().expect("a secret root");
        for (name, value, mode) in files {
            let path = root.path().join(name);
            std::fs::write(&path, value).expect("write a synthetic secret");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(*mode))
                .expect("set the synthetic secret mode");
        }
        let resolver =
            SecretResolver::new([SecretProvider::File], root.path()).expect("a file-only resolver");
        BasicCredential::resolve("kobo-submissions", &source_config(), &resolver)
            .expect_err("the credential is refused")
            .to_string()
    }

    #[test]
    fn a_missing_credential_file_names_the_member_the_reference_and_the_fix() {
        let message = refusal_for(&[("username", b"kobo-webhook", 0o600)]);
        assert!(
            message.starts_with("adapter.job.hook-credential: "),
            "{message}"
        );
        assert!(
            message.contains("hookIngress.sources.kobo-submissions.passwordRef"),
            "{message}"
        );
        assert!(message.contains("secret:file/password"), "{message}");
        assert!(message.contains("missing"), "{message}");
    }

    #[test]
    fn an_unsafe_credential_file_names_the_required_mode() {
        let message = refusal_for(&[
            ("username", b"kobo-webhook", 0o600),
            ("password", b"synthetic-password", 0o644),
        ]);
        assert!(
            message.contains("hookIngress.sources.kobo-submissions.passwordRef"),
            "{message}"
        );
        assert!(message.contains("0400 or 0600"), "{message}");
    }

    #[test]
    fn a_trailing_newline_is_refused_with_the_fix_not_left_to_fail_as_401() {
        let message = refusal_for(&[
            ("username", b"kobo-webhook", 0o600),
            ("password", b"synthetic-password\n", 0o600),
        ]);
        assert!(
            message.contains("hookIngress.sources.kobo-submissions.passwordRef"),
            "{message}"
        );
        assert!(message.contains("secret:file/password"), "{message}");
        assert!(message.contains("ends with a newline"), "{message}");
        assert!(message.contains("printf '%s'"), "{message}");
        assert!(!message.contains("synthetic-password"), "{message}");
    }

    #[test]
    fn a_username_with_a_colon_is_refused_with_its_member() {
        let message = refusal_for(&[
            ("username", b"kobo:webhook", 0o600),
            ("password", b"synthetic-password", 0o600),
        ]);
        assert!(
            message.contains("hookIngress.sources.kobo-submissions.usernameRef"),
            "{message}"
        );
        assert!(message.contains("':'"), "{message}");
        assert!(!message.contains("kobo:webhook"), "{message}");
    }

    #[tokio::test]
    async fn bounded_body_discard_never_returns_or_parses_the_body() {
        let body = axum::body::Body::from(vec![b'x'; 1024]);
        assert_eq!(discard_body(body).await, Ok(1024));
        let over = axum::body::Body::from(vec![b'x'; MAX_HOOK_BODY_BYTES + 1]);
        assert_eq!(discard_body(over).await, Err(HookRefusal::BodyTooLarge));
    }

    #[tokio::test]
    async fn real_http_ingress_authenticates_before_rate_and_coalesces_duplicates() {
        let (address, _gate, task) = test_server("/hooks/kobo", 2).await;
        let client = registry_platform_httputil::reqwest_client();
        let url = format!("http://{address}/hooks/kobo");

        let unauthenticated = client
            .post(&url)
            .header(AUTHORIZATION, basic_header("wrong"))
            .body("untrusted-body-marker")
            .send()
            .await
            .expect("the loopback request completes");
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauthenticated.text().await.expect("a static response"),
            r#"{"code":"adapter.job.hook-unauthenticated"}"#
        );

        for expected in [r#"{"status":"started"}"#, r#"{"status":"joined"}"#] {
            let accepted = client
                .post(&url)
                .header(AUTHORIZATION, basic_header("correct horse battery staple"))
                .body("untrusted-body-marker")
                .send()
                .await
                .expect("the loopback request completes");
            assert_eq!(accepted.status(), StatusCode::ACCEPTED);
            assert_eq!(accepted.text().await.expect("a static response"), expected);
        }

        let limited = client
            .post(&url)
            .header(AUTHORIZATION, basic_header("correct horse battery staple"))
            .send()
            .await
            .expect("the loopback request completes");
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers()[RETRY_AFTER], "1");
        task.abort();
        assert!(task
            .await
            .expect_err("the test server was explicitly cancelled")
            .is_cancelled());
    }

    #[tokio::test]
    async fn oversized_body_is_refused_before_it_can_start_a_pass() {
        let (address, gate, task) = test_server("/hooks/kobo", 2).await;
        let response = registry_platform_httputil::reqwest_client()
            .post(format!("http://{address}/hooks/kobo"))
            .header(AUTHORIZATION, basic_header("correct horse battery staple"))
            .body(vec![b'x'; MAX_HOOK_BODY_BYTES + 1])
            .send()
            .await
            .expect("the loopback request completes");
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(gate.handle_hook(), HookAdmission::Started);
        task.abort();
        assert!(task
            .await
            .expect_err("the test server was explicitly cancelled")
            .is_cancelled());
    }

    #[tokio::test]
    async fn authenticated_body_that_stalls_is_timed_out_without_waking_a_pass() {
        let (_root, resolver) = secret_resolver();
        let source = Arc::new(HookSource {
            credential: BasicCredential::resolve("kobo-submissions", &source_config(), &resolver)
                .expect("the credential resolves"),
            limiter: TokenBucketLimiter::new(TokenBucketConfig {
                requests_per_minute: 60,
                burst: 2,
            })
            .expect("a bounded rate limit"),
        });
        let gate = Arc::new(HookPassGate::default());
        let metrics = Arc::new(JobMetrics::default());
        let state = IngressState {
            sources: Arc::new(BTreeMap::from([("/hooks/kobo".to_string(), source)])),
            gate: Arc::clone(&gate),
            metrics: Arc::clone(&metrics),
        };
        let stream = futures::stream::once(async {
            Ok::<_, std::convert::Infallible>(axum::body::Bytes::from_static(b"{"))
        })
        .chain(futures::stream::pending());
        let request = Request::builder()
            .method(Method::POST)
            .uri("/hooks/kobo")
            .header(AUTHORIZATION, basic_header("correct horse battery staple"))
            .body(Body::from_stream(stream))
            .expect("a streaming hook request");

        let response = receive_hook_until(State(state), request, std::future::ready(())).await;
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("the static timeout response reads");
        assert_eq!(
            body.as_ref(),
            br#"{"code":"adapter.job.hook-body-timeout"}"#
        );
        assert_eq!(gate.handle_hook(), HookAdmission::Started);
        assert!(metrics
            .render(None)
            .lines()
            .any(|line| line == "adapter_job_hook_refusals_total{reason=\"body-timeout\"} 1"));
    }

    #[tokio::test]
    async fn refused_hook_requests_are_counted_by_reason() {
        let (root, resolver) = secret_resolver();
        let source = Arc::new(HookSource {
            credential: BasicCredential::resolve("kobo-submissions", &source_config(), &resolver)
                .expect("the credential resolves"),
            limiter: TokenBucketLimiter::new(TokenBucketConfig {
                requests_per_minute: 60,
                burst: 1,
            })
            .expect("a bounded rate limit"),
        });
        let metrics = Arc::new(JobMetrics::default());
        let state = IngressState {
            sources: Arc::new(BTreeMap::from([("/hooks/kobo".to_string(), source)])),
            gate: Arc::new(HookPassGate::default()),
            metrics: Arc::clone(&metrics),
        };
        let send = |method: Method, path: &str, authorization: String| {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header(AUTHORIZATION, authorization)
                .body(Body::empty())
                .expect("a hook request");
            receive_hook_until(State(state.clone()), request, std::future::pending())
        };
        let password =
            std::fs::read_to_string(root.path().join("password")).expect("the synthetic password");
        let good = basic_header(&password);
        let wrong = basic_header(&uuid::Uuid::new_v4().to_string());
        assert_eq!(
            send(Method::POST, "/hooks/elsewhere", good.clone())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(Method::GET, "/hooks/kobo", good.clone())
                .await
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            send(Method::POST, "/hooks/kobo", wrong).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(Method::POST, "/hooks/kobo", good.clone())
                .await
                .status(),
            StatusCode::ACCEPTED
        );
        assert_eq!(
            send(Method::POST, "/hooks/kobo", good.clone())
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        let text = metrics.render(None);
        for reason in ["not-found", "method", "unauthenticated", "rate-limited"] {
            let line = format!("adapter_job_hook_refusals_total{{reason=\"{reason}\"}} 1");
            assert!(text.lines().any(|found| found == line), "{reason}: {text}");
        }
        assert!(
            text.lines()
                .any(|line| line == "adapter_job_hook_refusals_total{reason=\"body-timeout\"} 0"),
            "an accepted hook is not a refusal"
        );
    }

    #[tokio::test]
    async fn each_refused_credential_is_counted_under_its_check_with_an_unchanged_answer() {
        let (root, resolver) = secret_resolver();
        let source = Arc::new(HookSource {
            credential: BasicCredential::resolve("kobo-submissions", &source_config(), &resolver)
                .expect("the credential resolves"),
            limiter: TokenBucketLimiter::new(TokenBucketConfig {
                requests_per_minute: 60,
                burst: 1,
            })
            .expect("a bounded rate limit"),
        });
        let metrics = Arc::new(JobMetrics::default());
        let state = IngressState {
            sources: Arc::new(BTreeMap::from([("/hooks/kobo".to_string(), source)])),
            gate: Arc::new(HookPassGate::default()),
            metrics: Arc::clone(&metrics),
        };
        let send = |headers: Vec<String>| {
            let mut request = Request::builder().method(Method::POST).uri("/hooks/kobo");
            for value in headers {
                request = request.header(AUTHORIZATION, value);
            }
            receive_hook_until(
                State(state.clone()),
                request.body(Body::empty()).expect("a hook request"),
                std::future::pending(),
            )
        };
        let password =
            std::fs::read_to_string(root.path().join("password")).expect("the synthetic password");
        let good = basic_header(&password);
        let wrong = basic_header(&uuid::Uuid::new_v4().to_string());
        let unauthenticated = [
            (vec![], "credential-missing"),
            (vec!["Bearer token".to_string()], "credential-missing"),
            (vec![good.clone(), good.clone()], "credential-malformed"),
            (vec!["Basic !!!".to_string()], "credential-malformed"),
            (vec![wrong], "shared-secret"),
        ];
        for (headers, check) in &unauthenticated {
            let answer = send(headers.clone()).await;
            assert_eq!(answer.status(), StatusCode::UNAUTHORIZED, "{check}");
            assert_eq!(
                answer.headers().get(WWW_AUTHENTICATE),
                Some(&HeaderValue::from_static(
                    "Basic realm=\"adapter-job-hook\", charset=\"UTF-8\""
                ))
            );
            let body = axum::body::to_bytes(answer.into_body(), 1024)
                .await
                .expect("a static body");
            assert_eq!(&body[..], br#"{"code":"adapter.job.hook-unauthenticated"}"#);
        }
        assert_eq!(
            send(vec![good.clone()]).await.status(),
            StatusCode::ACCEPTED
        );
        let limited = send(vec![good]).await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().contains_key(RETRY_AFTER));
        let text = metrics.render(None);
        let counted = |check: &str| {
            let line = format!("adapter_job_request_refusals_total{{check=\"{check}\"}}");
            text.lines()
                .find_map(|found| found.strip_prefix(&format!("{line} ")))
                .unwrap_or_else(|| panic!("{check} is declared: {text}"))
                .to_owned()
        };
        assert_eq!(counted("credential-missing"), "2");
        assert_eq!(counted("credential-malformed"), "2");
        assert_eq!(counted("shared-secret"), "1");
        assert_eq!(counted("rate-limit"), "1");
        assert_eq!(counted("scope"), "0");
    }

    #[test]
    fn every_refusal_status_maps_to_its_own_counted_reason() {
        let table = [
            (StatusCode::NOT_FOUND, "not-found"),
            (StatusCode::METHOD_NOT_ALLOWED, "method"),
            (StatusCode::UNAUTHORIZED, "unauthenticated"),
            (StatusCode::TOO_MANY_REQUESTS, "rate-limited"),
            (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            (StatusCode::REQUEST_TIMEOUT, "body-timeout"),
            (StatusCode::PAYLOAD_TOO_LARGE, "body-too-large"),
            (StatusCode::BAD_REQUEST, "body-unreadable"),
        ];
        let metrics = JobMetrics::default();
        for (status, reason) in table {
            assert_eq!(refusal_reason(status), Some(reason), "{status}");
            metrics.record_hook_refusal(reason);
        }
        assert_eq!(refusal_reason(StatusCode::ACCEPTED), None);
        let declared: BTreeSet<&str> = crate::metrics::HOOK_REFUSALS.into_iter().collect();
        let mapped: BTreeSet<&str> = table.iter().map(|(_, reason)| *reason).collect();
        assert_eq!(mapped, declared, "the table covers every declared reason");
        let text = metrics.render(None);
        for (_, reason) in table {
            let line = format!("adapter_job_hook_refusals_total{{reason=\"{reason}\"}} 1");
            assert!(text.lines().any(|found| found == line), "{reason}: {text}");
        }
    }

    #[tokio::test]
    async fn partial_request_head_cannot_hold_graceful_shutdown_past_the_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback test listener");
        let address = listener.local_addr().expect("the bound address");
        let server = HookIngressServer {
            listener,
            router: Router::new().fallback(any(|| async { StatusCode::NOT_FOUND })),
            loop_running: Arc::new(AtomicBool::new(true)),
        };
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(server.serve_with_shutdown_timeout(
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_millis(25),
        ));

        let mut partial = std::net::TcpStream::connect(address)
            .expect("a real loopback client connects to the hook listener");
        partial
            .write_all(b"POST /hooks/kobo HTTP/1.1\r\nHost: loopback\r\nX-Stalled: ")
            .expect("write an intentionally incomplete request head");
        let barrier = registry_platform_httputil::reqwest_client()
            .get(format!("http://{address}/accepted-after-partial"))
            .send()
            .await
            .expect("the accept loop continues past the partial connection");
        assert_eq!(barrier.status(), StatusCode::NOT_FOUND);
        barrier
            .bytes()
            .await
            .expect("the accept-loop barrier response drains");

        shutdown.send(()).expect("signal hook-server shutdown");
        let result = tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .expect("the outer hook shutdown bound completes")
            .expect("the hook server task joins");
        assert_eq!(result, Err(HookIngressError::ShutdownTimeout));
        drop(partial);
    }

    #[tokio::test]
    async fn real_router_preserves_unreserved_punctuation_and_never_decodes_unicode_paths() {
        let accepted_path = "/hooks/kobo-submissions_v1.~ready";
        let (address, _gate, task) = test_server(accepted_path, 2).await;
        let client = registry_platform_httputil::reqwest_client();
        let authorization = basic_header("correct horse battery staple");

        let accepted = client
            .post(format!("http://{address}{accepted_path}"))
            .header(AUTHORIZATION, &authorization)
            .send()
            .await
            .expect("the unreserved path reaches the real router");
        assert_eq!(accepted.status(), StatusCode::ACCEPTED);

        let encoded_unicode = client
            .post(format!("http://{address}/hooks/caf%C3%A9"))
            .header(AUTHORIZATION, authorization)
            .send()
            .await
            .expect("the encoded path reaches the real router");
        assert_eq!(encoded_unicode.status(), StatusCode::NOT_FOUND);

        task.abort();
        assert!(task
            .await
            .expect_err("the test server was explicitly cancelled")
            .is_cancelled());
    }

    #[tokio::test]
    async fn hook_ingress_refusals_match_golden_and_name_failed_check_in_development() {
        use registry_platform_config::Posture;
        use serde_json::{json, Map, Value};

        async fn drive(posture: Posture) -> (Value, String) {
            let (root, resolver) = secret_resolver();
            let source = Arc::new(HookSource {
                credential: BasicCredential::resolve(
                    "kobo-submissions",
                    &source_config(),
                    &resolver,
                )
                .expect("the credential resolves"),
                limiter: TokenBucketLimiter::new(TokenBucketConfig {
                    requests_per_minute: 60,
                    burst: 1,
                })
                .expect("a bounded rate limit"),
            });
            let metrics = Arc::new(JobMetrics::default());
            let plan = HookIngressPlan {
                posture,
                bind: "127.0.0.1:0".parse().expect("loopback address"),
                state: IngressState {
                    sources: Arc::new(BTreeMap::from([("/hooks/kobo".to_string(), source)])),
                    gate: Arc::new(HookPassGate::default()),
                    metrics: Arc::clone(&metrics),
                },
            };
            let readiness = HookReadiness::new(
                Pool::builder(deadpool_postgres::Manager::new(
                    tokio_postgres::Config::new(),
                    tokio_postgres::NoTls,
                ))
                .build()
                .unwrap(),
                "fixture-job".to_owned(),
                &PostureReport::new(registry_platform_config::DeclaredPosture {
                    posture,
                    source: registry_platform_config::PostureSource::Flag,
                }),
                Arc::new(AtomicBool::new(false)),
                tokio::sync::watch::channel(false).1,
            );
            let server = plan.bind(readiness).await.expect("bind hook ingress");
            let address = server.local_addr().expect("bound local addr");
            let task = tokio::spawn(async move { server.serve(std::future::pending()).await });
            let client = registry_platform_httputil::reqwest_client();
            let refusals_before = metrics.render(None);
            let path = format!("http://{address}{READY_PATH}");
            let inactive = client.get(&path).send().await.expect("inactive readiness");
            assert_eq!(inactive.status(), StatusCode::SERVICE_UNAVAILABLE);
            let wrong_method = client
                .post(&path)
                .send()
                .await
                .expect("probe method refusal");
            assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(metrics.render(None), refusals_before);
            let password = std::fs::read_to_string(root.path().join("password"))
                .expect("the synthetic password");
            let good = basic_header(&password);
            let wrong = basic_header(&uuid::Uuid::new_v4().to_string());

            let send = |headers: Vec<String>| {
                let client = client.clone();
                let url = format!("http://{address}/hooks/kobo");
                async move {
                    let mut req = client.post(url);
                    for value in headers {
                        req = req.header(AUTHORIZATION, value);
                    }
                    let resp = req.send().await.expect("send hook request");
                    let status = resp.status().as_u16();
                    let mut kept = Map::new();
                    for name in ["content-type", "www-authenticate", "retry-after"] {
                        if let Some(value) = resp.headers().get(name) {
                            kept.insert(
                                name.to_owned(),
                                json!(value.to_str().expect("printable header")),
                            );
                        }
                    }
                    let body: Value =
                        serde_json::from_slice(&resp.bytes().await.expect("body")).expect("json");
                    (status, kept, body)
                }
            };

            let mut answers = Map::new();
            for (name, headers, expected_check) in [
                ("no-authorization", vec![], "credential-missing"),
                (
                    "bearer-scheme",
                    vec!["Bearer synthetic-token".to_owned()],
                    "credential-missing",
                ),
                (
                    "repeated-authorization",
                    vec![good.clone(), good.clone()],
                    "credential-malformed",
                ),
                (
                    "malformed-basic-payload",
                    vec!["Basic !!!".to_owned()],
                    "credential-malformed",
                ),
                ("wrong-shared-secret", vec![wrong], "shared-secret"),
            ] {
                let (status, headers, mut body) = send(headers).await;
                if posture == Posture::Development {
                    assert_eq!(
                        body.as_object_mut()
                            .expect("object")
                            .remove("failedCheck")
                            .and_then(|v| v.as_str().map(str::to_owned)),
                        Some(expected_check.to_owned()),
                        "{name} in development must name failedCheck"
                    );
                } else {
                    assert!(
                        body.get("failedCheck").is_none(),
                        "{name} in production must not expose failedCheck: {body}"
                    );
                }
                answers.insert(
                    name.to_owned(),
                    json!({"status": status, "headers": headers, "body": body}),
                );
            }

            // Consume the burst of 1 so the next valid call triggers RateLimit (429).
            let (accepted_status, _, _) = send(vec![good.clone()]).await;
            assert_eq!(accepted_status, StatusCode::ACCEPTED.as_u16());
            let (status, headers, mut body) = send(vec![good]).await;
            if posture == Posture::Development {
                assert_eq!(
                    body.as_object_mut()
                        .expect("object")
                        .remove("failedCheck")
                        .and_then(|v| v.as_str().map(str::to_owned)),
                    Some("rate-limit".to_owned()),
                    "rate-limited in development must name failedCheck"
                );
            } else {
                assert!(
                    body.get("failedCheck").is_none(),
                    "rate-limited in production must not expose failedCheck: {body}"
                );
            }
            answers.insert(
                "rate-limited".to_owned(),
                json!({"status": status, "headers": headers, "body": body}),
            );

            task.abort();
            (Value::Object(answers), metrics.render(None))
        }

        let (production, prod_metrics) = drive(Posture::Production).await;
        let (development, dev_metrics) = drive(Posture::Development).await;
        assert_eq!(
            production, development,
            "development hook refusals match production once failedCheck is stripped"
        );
        for text in [prod_metrics, dev_metrics] {
            for (check, count) in [
                ("credential-missing", "2"),
                ("credential-malformed", "2"),
                ("shared-secret", "1"),
                ("rate-limit", "1"),
            ] {
                let line =
                    format!("adapter_job_request_refusals_total{{check=\"{check}\"}} {count}");
                assert!(
                    text.lines().any(|found| found == line),
                    "expected {line} in:\n{text}"
                );
            }
        }

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/hook_refusals.json");
        let rendered = format!("{}\n", serde_json::to_string_pretty(&production).unwrap());
        if std::env::var_os("ADAPTER_JOB_UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &rendered).unwrap();
        }
        let expected = std::fs::read_to_string(&path).expect("tests/golden/hook_refusals.json");
        assert_eq!(rendered, expected);
    }
}
