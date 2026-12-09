// SPDX-License-Identifier: Apache-2.0

//! The gateway's authorization check.
//!
//! The gateway forwards the original method, path with query, and a few
//! headers to the check listener under [`CHECK_PREFIX`]. The check answers 200
//! to allow, with the headers to add upstream, or a denial the gateway returns
//! to the browser unchanged. The service checks; it never proxies.
//!
//! The router here is served on the check listener only. The router for the
//! public listener must not carry a `/check` route: its tests assert that with
//! the helper in [`testing`].

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use registry_platform_httputil::BearerToken;
use registry_platform_ratelimit::token_bucket::{TokenBucketConfig, TokenBucketLimiter};
use tokio::sync::{OwnedMutexGuard, Semaphore};
use tokio::time::{timeout_at, Instant};

use crate::call_ends::{CallEnds, LiveCalls};
#[cfg(test)]
use crate::config::SESSION_COOKIE;
use crate::config::{
    prefix_holds, FunctionConfig, ModuleConfig, ModuleProduct, Route, RuntimeConfig,
    FUNCTIONS_PREFIX,
};
use crate::cookies::BrowserCookie;
use crate::grants::{GrantError, Grants};
use crate::journal::{Action, CallFacts, Journal, Outcome};
use crate::pass::{BootId, MintError, Pass, PassGrant, PassHolder, PassProduct, PassTable};
use crate::public_calls::{PublicCalls, PublicOutcome};
use crate::store::{
    random_token, well_formed_token, Access, CheckedAccess, Live, SessionKey, Store,
};
use crate::wire::{
    problem, ProblemKind, ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE, CALL_CALLER_HEADER,
    CALL_ID_HEADER, CALL_PASS_HEADER, CALL_TIMEOUT_HEADER, CARRIER_STATUS, CLIENT_HEADER,
    FETCH_SITE_HEADER, ORIGIN_HEADER, SESSION_STATUS_HEADER, SOURCE_PROFILE_HEADER,
    TRACEPARENT_HEADER,
};

/// The path prefix the gateway adds to the original path.
pub const CHECK_PREFIX: &str = "/check";

/// The sign-in route a page request without a session is sent to.
pub const SIGN_IN_PATH: &str = "/session/sign-in";

/// What the check decided for one request.
#[derive(Debug)]
pub enum Decision {
    /// Let the call through. `authorization` is the bearer token to attach to
    /// a module call; a page call carries none.
    Allow { authorization: Option<BearerToken> },
    /// Send the browser to sign in. Holds the `Location` value.
    SignIn(String),
    /// 403 `session.refused`.
    Refused,
    /// 401 `session.expired`.
    Expired,
    /// A machine bearer failed an admission rule.
    MachineRefused,
    /// A machine write did not carry its caller's idempotency key.
    MissingMachineKey,
    /// A verified Coordinator caller sent malformed run headers.
    CoordinatorRunHeaders,
    /// A verified Coordinator caller had no time left to start.
    CoordinatorTimeout,
    /// A function call exceeded its available capacity or service call budget.
    RateLimited { retry_after: u64 },
    /// 503 `session.unavailable`.
    Unavailable,
    /// Let a page's call to a service function through with a call pass and
    /// no token.
    Call(Box<CallHeaders>),
    /// 503 `session.busy`: no pass may be minted now.
    Busy,
    /// 403 `session.call-ended`: the pass is unknown, given back or past its
    /// deadline.
    CallEnded,
    /// 503 `session.restarted`: the pass is from before a restart.
    Restarted,
    /// 409 `session.declaration-mismatch`: the swap names another
    /// declaration than the runtime file's.
    DeclarationMismatch,
    /// 404 `session.not-found`: a path under the functions' prefix that no
    /// declared function holds. It is no function call.
    NotFound,
    /// Any other answer to a function call, with the id the call was given,
    /// so a page can report it.
    CallRefused {
        call_id: String,
        answer: Box<Decision>,
    },
}

/// What the check tells a function's host about one call.
pub struct CallHeaders {
    pass: Pass,
    /// 32 lower-case hex, also the trace id.
    call_id: String,
    /// [`crate::wire::CALL_CALLER_HEADER`]'s value.
    caller: String,
    /// The time the call has left, in milliseconds.
    timeout_milliseconds: u128,
    /// [`crate::wire::TRACEPARENT_HEADER`]'s value.
    traceparent: String,
    machine: Option<machine_door::MachineHeaders>,
    public: bool,
}

impl std::fmt::Debug for CallHeaders {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CallHeaders")
            .field("pass", &self.pass)
            .field("call_id", &self.call_id)
            .field("caller", &"..")
            .field("timeout_milliseconds", &self.timeout_milliseconds)
            .field("traceparent", &self.traceparent)
            .finish()
    }
}

fn header_value(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).expect("a call header value is base64url, hex or digits")
}

impl Decision {
    fn allow(authorization: Option<BearerToken>) -> Self {
        Self::Allow { authorization }
    }

    /// The response the gateway receives.
    #[must_use]
    pub fn into_response(self) -> Response {
        let (authorization, removed) = match self {
            Self::Allow {
                authorization: None,
            } => (None, "cookie,authorization,registry-source-authorization"),
            Self::Allow { authorization } => {
                (authorization, "cookie,registry-source-authorization")
            }
            Self::SignIn(location) => {
                let mut response = Response::new(Body::empty());
                *response.status_mut() = StatusCode::FOUND;
                let headers = response.headers_mut();
                headers.insert(
                    header::LOCATION,
                    HeaderValue::from_str(&location)
                        .expect("a percent-encoded return path is header-safe"),
                );
                headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                headers.insert(
                    HeaderName::from_static(ANSWER_MARKER_HEADER),
                    HeaderValue::from_static(ANSWER_MARKER_VALUE),
                );
                return response;
            }
            Self::Refused => return problem(ProblemKind::Refused, StatusCode::FORBIDDEN),
            Self::Expired => return problem(ProblemKind::Expired, StatusCode::UNAUTHORIZED),
            Self::MachineRefused => {
                let mut answer = problem(ProblemKind::Refused, StatusCode::UNAUTHORIZED);
                answer
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                return answer;
            }
            Self::MissingMachineKey => {
                return crate::wire::problem_detail(
                    ProblemKind::Refused,
                    StatusCode::BAD_REQUEST,
                    Some("Machine requests other than GET or HEAD require one idempotency-key header."),
                );
            }
            Self::CoordinatorRunHeaders => {
                return problem(ProblemKind::CoordinatorRunHeaders, StatusCode::BAD_REQUEST);
            }
            Self::CoordinatorTimeout => {
                return problem(ProblemKind::CoordinatorTimeout, StatusCode::GATEWAY_TIMEOUT);
            }
            Self::RateLimited { retry_after } => {
                let mut answer = problem(ProblemKind::RateLimited, StatusCode::TOO_MANY_REQUESTS);
                answer
                    .headers_mut()
                    .insert(header::RETRY_AFTER, header_value(&retry_after.to_string()));
                return answer;
            }
            Self::Unavailable => {
                return problem(ProblemKind::Unavailable, StatusCode::SERVICE_UNAVAILABLE);
            }
            Self::Busy => return problem(ProblemKind::Busy, StatusCode::SERVICE_UNAVAILABLE),
            Self::CallEnded => return problem(ProblemKind::CallEnded, StatusCode::FORBIDDEN),
            Self::Restarted => {
                return problem(ProblemKind::Restarted, StatusCode::SERVICE_UNAVAILABLE);
            }
            Self::NotFound => return problem(ProblemKind::NotFound, StatusCode::NOT_FOUND),
            Self::DeclarationMismatch => {
                return problem(ProblemKind::DeclarationMismatch, StatusCode::CONFLICT);
            }
            Self::CallRefused { call_id, answer } => {
                let mut response = answer.into_response();
                response.headers_mut().insert(
                    HeaderName::from_static(CALL_ID_HEADER),
                    header_value(&call_id),
                );
                return response;
            }
            Self::Call(call) => {
                let mut response = Response::new(Body::empty());
                let headers = response.headers_mut();
                // The function's host is not a product: it never sees the
                // person's token, the browser's bearer or Session's cookies.
                headers.insert(
                    HeaderName::from_static("x-envoy-auth-headers-to-remove"),
                    HeaderValue::from_static(if call.machine.is_some() {
                        crate::wire::MACHINE_REMOVES
                    } else if call.public {
                        "authorization,cookie,forwarded,user-agent,x-forwarded-for,x-request-id,tracestate,baggage"
                    } else {
                        "authorization"
                    }),
                );
                if let Some(machine) = &call.machine {
                    machine.attach(headers);
                }
                for (name, value) in [
                    (CALL_PASS_HEADER, header_value(call.pass.expose())),
                    (CALL_ID_HEADER, header_value(&call.call_id)),
                    (
                        CALL_TIMEOUT_HEADER,
                        header_value(&call.timeout_milliseconds.to_string()),
                    ),
                    (CALL_CALLER_HEADER, header_value(&call.caller)),
                    (TRACEPARENT_HEADER, header_value(&call.traceparent)),
                ] {
                    headers.insert(HeaderName::from_static(name), value);
                }
                return response;
            }
        };
        let mut response = Response::new(Body::empty());
        let headers = response.headers_mut();
        // Envoy overwrites an attached bearer before it applies these removals.
        headers.insert(
            HeaderName::from_static("x-envoy-auth-headers-to-remove"),
            HeaderValue::from_static(removed),
        );
        if let Some(token) = authorization {
            headers.insert(header::AUTHORIZATION, token.authorization_header_value());
        }
        response
    }

    /// The outcome word logs carry.
    fn outcome(&self) -> &'static str {
        match self {
            Self::Allow { .. } => "allow",
            Self::SignIn(_) => "sign-in",
            Self::Refused => "refused",
            Self::Expired => "expired",
            Self::MachineRefused
            | Self::MissingMachineKey
            | Self::CoordinatorRunHeaders
            | Self::CoordinatorTimeout => "refused",
            Self::RateLimited { .. } => "rate-limited",
            Self::Unavailable => "unavailable",
            Self::Call(_) => "call",
            Self::Busy => "busy",
            Self::CallEnded => "call-ended",
            Self::Restarted => "restarted",
            Self::NotFound => "not-found",
            Self::DeclarationMismatch => "declaration-mismatch",
            Self::CallRefused { answer, .. } => answer.outcome(),
        }
    }
}

/// How many renewals may be in flight at the issuer at once, across all
/// sessions. A check that finds none free allows with its unexpired token.
const MAXIMUM_CONCURRENT_REFRESHES: usize = 32;

struct Inner<G> {
    config: Arc<RuntimeConfig>,
    store: Arc<Store>,
    grants: G,
    /// Where a session ended by a refused renewal, and each function call, is
    /// recorded. A function call is refused without one.
    journal: Option<Arc<Journal>>,
    /// Where the end of each call's pass is written, with a journal.
    ends: Option<Arc<CallEnds>>,
    public_calls: Option<Arc<PublicCalls>>,
    public_limiter: TokenBucketLimiter,
    /// The live call passes.
    passes: Arc<PassTable>,
    service_tokens: Option<crate::service_tokens::ServiceTokens>,
    refresh_permits: Semaphore,
    /// How many renewals have reached the session's renewal lock.
    #[cfg(test)]
    lock_requests: std::sync::atomic::AtomicUsize,
}

/// Decides each request the gateway forwards.
pub struct Checker<G: Grants> {
    inner: Arc<Inner<G>>,
}

impl<G: Grants> Clone for Checker<G> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<G: Grants> Checker<G> {
    #[must_use]
    pub fn new(config: Arc<RuntimeConfig>, store: Arc<Store>, grants: G) -> Self {
        // A service whose random source fails at start cannot mint a pass;
        // it stops here, before it serves.
        let boot = BootId::random().expect("the operating system random source failed at start");
        let mut passes = PassTable::new(config.passes(), store.clock(), boot);
        if let Some(functions) = &config.functions {
            passes = passes.with_service_rate(functions.service_calls_per_person);
        }
        let passes = Arc::new(passes);
        store.attach_passes(passes.clone());
        let public_limiter = public_limiter(&config);
        Self {
            inner: Arc::new(Inner {
                config,
                store,
                grants,
                journal: None,
                ends: None,
                public_calls: None,
                public_limiter,
                passes,
                service_tokens: None,
                refresh_permits: Semaphore::new(MAXIMUM_CONCURRENT_REFRESHES),
                #[cfg(test)]
                lock_requests: std::sync::atomic::AtomicUsize::new(0),
            }),
        }
    }

    /// Allow at most `limit` renewals in flight at the issuer at once. Only
    /// call this before the checker is cloned.
    #[must_use]
    pub fn with_refresh_limit(mut self, limit: usize) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("a checker is configured before it is cloned")
            .refresh_permits = Semaphore::new(limit);
        self
    }

    /// Record sessions that end because the issuer refused their renewal,
    /// and each function call. Only call this before the checker is cloned.
    #[must_use]
    pub fn with_journal(mut self, journal: Arc<Journal>) -> Self {
        let inner =
            Arc::get_mut(&mut self.inner).expect("a checker is configured before it is cloned");
        let ends = CallEnds::new(journal.clone());
        let sink = ends.clone();
        let public_calls = inner
            .config
            .functions()
            .iter()
            .any(FunctionConfig::is_public)
            .then(|| PublicCalls::new(journal.clone(), inner.store.clock()));
        let public = public_calls.clone();
        inner.passes.on_end(Box::new(move |ended| {
            if let Some(counts) = &public {
                if counts.record_end(&ended) {
                    return;
                }
            }
            sink.record(ended);
        }));
        inner.ends = Some(ends);
        inner.public_calls = public_calls;
        inner.journal = Some(journal);
        self
    }

    pub(crate) fn with_service_tokens(
        mut self,
        tokens: crate::service_tokens::ServiceTokens,
    ) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("a checker is configured before it is cloned")
            .service_tokens = Some(tokens);
        self
    }

    /// The passes of this checker and where their ends are written, so the
    /// service's stop can end them.
    #[must_use]
    pub fn live_calls(&self) -> LiveCalls {
        LiveCalls {
            passes: self.inner.passes.clone(),
            ends: self.inner.ends.clone(),
            public_calls: self.inner.public_calls.clone(),
        }
    }

    /// The call passes the check mints and the pass door swaps.
    #[must_use]
    pub fn passes(&self) -> &Arc<PassTable> {
        &self.inner.passes
    }

    /// Decide the request the gateway forwarded: `target` is the path with
    /// query as the gateway sent it, `/check` prefix included.
    pub async fn decide(&self, method: &Method, target: &str, headers: &HeaderMap) -> Decision {
        let deadline = Instant::now() + self.inner.config.check_timeout();
        let Some(stripped) = strip_check_prefix(target) else {
            return Decision::Refused;
        };
        let path = stripped.split_once('?').map_or(stripped, |(path, _)| path);
        if !clean_path(path) {
            return Decision::Refused;
        }
        let config = &self.inner.config;
        let route = config.route(path);
        // With a function declared, nothing else may hold the functions'
        // prefix, so a path under it that no function holds names a function
        // that does not exist. It is no call: it gets no call id and no
        // journal entry, whoever asks.
        if (config.preview_root() || !config.functions().is_empty())
            && prefix_holds(FUNCTIONS_PREFIX, path)
            && !matches!(route, Some(Route::Function(_)))
        {
            tracing::info!(
                outcome = Decision::NotFound.outcome(),
                module = "unknown-function",
                "session check"
            );
            return Decision::NotFound;
        }
        let Some(route) = route else {
            return Decision::Refused;
        };
        match route {
            Route::Page(page) if page.public => {
                if *method != Method::GET && *method != Method::HEAD {
                    return Decision::Refused;
                }
                return match self.admit_unsigned_public().await {
                    Ok(()) => Decision::allow(None),
                    Err(answer) => answer,
                };
            }
            Route::Function(function) if function.is_public() => {
                return self.public_function_call(function, method, headers).await;
            }
            _ => {}
        }
        let label = match route {
            Route::Module(module) => module.id.as_str(),
            Route::Page(_) => "page",
            Route::Function(function) => function.id.as_str(),
        };
        // A function call has its id before anything is decided, so every
        // answer to it, a refusal included, can carry it.
        let call_id = match route {
            Route::Function(_) => match random_call_id() {
                Ok(id) => Some(id),
                Err(error) => {
                    tracing::error!(%error, "the operating system random source failed");
                    return Decision::Unavailable;
                }
            },
            _ => None,
        };
        let decision = self
            .decide_route(
                route,
                method,
                stripped,
                headers,
                deadline,
                call_id.as_deref(),
            )
            .await;
        tracing::info!(
            outcome = decision.outcome(),
            module = label,
            "session check"
        );
        match (call_id, decision) {
            (_, decision @ Decision::Call(_)) | (None, decision) => decision,
            (Some(call_id), answer) => Decision::CallRefused {
                call_id,
                answer: Box::new(answer),
            },
        }
    }

    async fn decide_route(
        &self,
        route: Route<'_>,
        method: &Method,
        original: &str,
        headers: &HeaderMap,
        deadline: Instant,
        call_id: Option<&str>,
    ) -> Decision {
        let config = &self.inner.config;
        let read = method == Method::GET || method == Method::HEAD;
        // An undeclared product can also be a Casework route. Refuse before
        // reading the session or renewing the ordinary audience grant.
        if headers.contains_key(SOURCE_PROFILE_HEADER)
            && matches!(
                &route,
                Route::Module(module)
                    if matches!(module.product, None | Some(ModuleProduct::Casework))
            )
        {
            return Decision::Refused;
        }
        // A request another site started never carries a token to a module,
        // or starts a function, whatever its method: it could trigger a read
        // with side effects.
        if matches!(route, Route::Module(_) | Route::Function(_))
            && matches!(
                single_header(headers, FETCH_SITE_HEADER),
                Ok(Some("cross-site")) | Err(())
            )
        {
            return Decision::Refused;
        }
        let allowed = match route {
            Route::Page(_) => read,
            Route::Module(module) if read && module.source_reads.is_some() => {
                function_entry(headers, &config.origin())
            }
            Route::Module(_) => read || same_origin_page_call(headers, &config.origin()),
            // A function may act for the person on any method, so every
            // method must come from the service's own page.
            Route::Function(_) => function_entry(headers, &config.origin()),
        };
        if !allowed {
            return Decision::Refused;
        }
        let key = BrowserCookie::Session
            .read(config, headers)
            .map(SessionKey::of_cookie);
        let live = key.and_then(|key| self.inner.store.live(&key).map(|live| (key, live)));
        let Some((key, live)) = live else {
            return match route {
                Route::Module(_) | Route::Function(_) => Decision::Expired,
                Route::Page(_) => sign_in(original),
            };
        };
        match route {
            Route::Page(page) if page.admits(&live.kind) => Decision::allow(None),
            Route::Page(_) => sign_in(original),
            Route::Module(module) => self.module_call(module, &key, &live, deadline).await,
            Route::Function(function) => {
                let (Some(call_id), Some(declaration)) = (call_id, config.declaration_digest())
                else {
                    return Decision::Unavailable;
                };
                let facts = CallFacts::admission(function.id.as_str(), call_id, declaration);
                if function.admits_page(&live.kind) {
                    return self
                        .function_call(function, &key, &live, call_id, facts)
                        .await;
                }
                let refused = AdmitRefusal {
                    outcome: Outcome::Refused,
                    problem: ProblemKind::Refused,
                    answer: Decision::Refused,
                };
                match self.caller_pseudonym(&key) {
                    Ok((journal, person)) => {
                        refused.record(journal, &live.kind, &person, facts).await
                    }
                    Err(answer) => answer,
                }
            }
        }
    }

    /// The journal and the pseudonym of the person of `key`, or the answer
    /// when either is missing.
    fn caller_pseudonym(&self, key: &SessionKey) -> Result<(&Journal, String), Decision> {
        let inner = &self.inner;
        let Some(journal) = &inner.journal else {
            tracing::error!("a function call was refused: the service has no audit journal");
            return Err(Decision::Unavailable);
        };
        let Some((issuer, subject)) = inner.store.person(key) else {
            return Err(Decision::Expired);
        };
        let Ok(pseudonym) = journal.person_at(&issuer, &subject) else {
            tracing::error!("a function call was refused: no pseudonym could be derived");
            return Err(Decision::Unavailable);
        };
        Ok((journal, pseudonym))
    }

    /// Mint a pass for a page's call to `function` and record the admission
    /// before the pass is given out. A call the journal cannot record does
    /// not go ahead, and its pass is released.
    async fn function_call(
        &self,
        function: &FunctionConfig,
        key: &SessionKey,
        live: &Live,
        call_id: &str,
        facts: CallFacts,
    ) -> Decision {
        let inner = &self.inner;
        let (journal, pseudonym) = match self.caller_pseudonym(key) {
            Ok(found) => found,
            Err(answer) => return answer,
        };
        let Some((issuer, subject)) = inner.store.person(key) else {
            return Decision::Expired;
        };
        let call_id = call_id.to_owned();
        let as_caller = function
            .as_caller
            .iter()
            .filter(|pair| {
                inner
                    .config
                    .modules
                    .iter()
                    .any(|module| module.id == pair.module && module.admits(&live.kind))
            })
            .map(|pair| PassProduct {
                product: pair.product.as_str().to_owned(),
                module: pair.module.as_str().to_owned(),
            })
            .collect();
        let lifetime = Duration::from_secs(u64::from(function.timeout_seconds.get()));
        let grant = PassGrant {
            holder: PassHolder::Person {
                session: *key,
                kind: live.kind.clone(),
                principal: pseudonym.clone(),
            },
            function: function.id.as_str().to_owned(),
            as_caller,
            as_service: crate::pass::PassService::declared(function),
            call_id: call_id.clone(),
            deadline: inner.passes.now() + lifetime,
        };
        let Some(claims) = inner.store.claims(key) else {
            return Decision::Expired;
        };
        let caller = caller_header(&issuer, &subject, &live.kind, claims);
        let traceparent = match random_hex(8) {
            Ok(span) => format!("00-{call_id}-{span}-01"),
            Err(error) => {
                tracing::error!(%error, "the operating system random source failed");
                return Decision::Unavailable;
            }
        };
        let pass = match inner.passes.mint(grant) {
            Ok(pass) => MintedPass {
                table: &inner.passes,
                pass: Some(pass),
            },
            Err(MintError::Busy) => {
                let busy = AdmitRefusal {
                    outcome: Outcome::Busy,
                    problem: ProblemKind::Busy,
                    answer: Decision::Busy,
                };
                return busy.record(journal, &live.kind, &pseudonym, facts).await;
            }
            Err(MintError::Random(error)) => {
                tracing::error!(%error, "the operating system random source failed");
                return Decision::Unavailable;
            }
        };
        if let Err(error) = journal
            .record_call(
                Action::FunctionAdmit,
                &live.kind,
                Some(&pseudonym),
                facts,
                Outcome::Ok,
                None,
            )
            .await
        {
            tracing::error!(%error, "a function call was refused: it could not be audited");
            return Decision::Unavailable;
        }
        let pass = pass.keep();
        let Some(remaining) = inner.passes.finish_admission(&pass) else {
            return Decision::CallRefused {
                call_id,
                answer: Box::new(Decision::CoordinatorTimeout),
            };
        };
        Decision::Call(Box::new(CallHeaders {
            pass,
            call_id,
            caller,
            timeout_milliseconds: remaining,
            traceparent,
            machine: None,
            public: false,
        }))
    }

    async fn public_function_call(
        &self,
        function: &FunctionConfig,
        method: &Method,
        headers: &HeaderMap,
    ) -> Decision {
        let inner = &self.inner;
        let (Some(declaration), Some(counts), Some(service)) = (
            inner.config.declaration_digest(),
            &inner.public_calls,
            crate::pass::PassService::declared(function),
        ) else {
            return Decision::Unavailable;
        };
        let refuse = |decision, outcome| {
            counts.record(function.id.as_str(), declaration, outcome);
            decision
        };
        if !public_function_entry(method, headers, &inner.config.origin()) {
            return refuse(Decision::Refused, PublicOutcome::RefusedAtAdmission);
        }
        if let Err(answer) = self.admit_unsigned_public().await {
            return refuse(answer, PublicOutcome::RefusedAtAdmission);
        }
        if !counts.ready().await {
            return refuse(Decision::Unavailable, PublicOutcome::Failed);
        }
        let (Ok(call_id), Ok(span)) = (random_call_id(), random_hex(8)) else {
            return refuse(Decision::Unavailable, PublicOutcome::Failed);
        };
        let lifetime = Duration::from_secs(u64::from(function.timeout_seconds.get()));
        let grant = PassGrant {
            holder: PassHolder::Public {
                declaration: declaration.to_owned(),
            },
            function: function.id.as_str().to_owned(),
            as_caller: Vec::new(),
            as_service: Some(service),
            call_id: call_id.clone(),
            deadline: inner.passes.now() + lifetime,
        };
        let pass = match inner.passes.mint(grant) {
            Ok(pass) => pass,
            Err(MintError::Busy) => {
                return refuse(Decision::Busy, PublicOutcome::RefusedAtAdmission)
            }
            Err(MintError::Random(_)) => {
                return refuse(Decision::Unavailable, PublicOutcome::Failed)
            }
        };
        let Some(remaining) = inner.passes.finish_admission(&pass) else {
            // A pass that expired in the table has already counted as failed.
            return Decision::Unavailable;
        };
        Decision::Call(Box::new(CallHeaders {
            pass,
            traceparent: format!("00-{call_id}-{span}-01"),
            call_id,
            caller: URL_SAFE_NO_PAD.encode(br#"{"kind":"public","via":"public"}"#),
            timeout_milliseconds: remaining,
            machine: None,
            public: true,
        }))
    }

    async fn admit_unsigned_public(&self) -> Result<(), Decision> {
        crate::public::App::<G>::admit(&self.inner.public_limiter, "public")
            .await
            .map_err(|wait| Decision::RateLimited {
                retry_after: wait.as_secs() + u64::from(wait.subsec_nanos() > 0),
            })
    }
}

fn public_limiter(config: &RuntimeConfig) -> TokenBucketLimiter {
    let rate = config.rate_limits.global_public;
    TokenBucketLimiter::new(TokenBucketConfig {
        requests_per_minute: rate.requests_per_minute.get(),
        burst: rate.burst.get(),
    })
    .expect("validated limits have a positive rate and burst")
}

/// A function call refused for a known caller: journaled before the answer
/// leaves, as an admission is.
struct AdmitRefusal {
    outcome: Outcome,
    problem: ProblemKind,
    answer: Decision,
}

impl AdmitRefusal {
    /// Record the function admission refusal, then give
    /// the answer; one the journal cannot record is unavailable.
    async fn record(
        self,
        journal: &Journal,
        kind: &str,
        person: &str,
        facts: CallFacts,
    ) -> Decision {
        match journal
            .record_call(
                Action::FunctionAdmit,
                kind,
                Some(person),
                facts,
                self.outcome,
                Some(self.problem.suffix()),
            )
            .await
        {
            Ok(()) => self.answer,
            Err(error) => {
                tracing::error!(%error, "a function call refusal could not be audited");
                Decision::Unavailable
            }
        }
    }
}

/// A pass minted for a call not yet given out: discarded when dropped, so a
/// call refused or dropped before [`MintedPass::keep`] leaves no pass behind
/// and no end.
struct MintedPass<'a> {
    table: &'a PassTable,
    pass: Option<Pass>,
}

impl MintedPass<'_> {
    fn keep(mut self) -> Pass {
        self.pass.take().expect("a minted pass is kept once")
    }
}

impl Drop for MintedPass<'_> {
    fn drop(&mut self) {
        if let Some(pass) = &self.pass {
            self.table.discard(pass.expose());
        }
    }
}

impl<G: Grants> Checker<G> {
    async fn module_call(
        &self,
        module: &ModuleConfig,
        key: &SessionKey,
        live: &Live,
        deadline: Instant,
    ) -> Decision {
        let inner = &self.inner;
        if !module.admits(&live.kind) {
            return Decision::Refused;
        }
        let Some(audience) = inner.config.module_audience(module) else {
            return Decision::Refused;
        };
        self.audience_call(key, live, audience, deadline).await
    }

    async fn audience_call(
        &self,
        key: &SessionKey,
        live: &Live,
        audience: &str,
        deadline: Instant,
    ) -> Decision {
        let inner = &self.inner;
        let (now, access) = match inner.store.checked_access(key, [audience]) {
            CheckedAccess::Present {
                now,
                grants: [access],
            } => (now, access),
            CheckedAccess::Gone => return Decision::Expired,
            CheckedAccess::Missing => return Decision::Refused,
        };
        match self
            .freshen(key, live, audience, &access, now, deadline)
            .await
        {
            Freshness::Current => Decision::allow(Some(access.token)),
            Freshness::Failed => Decision::Unavailable,
            Freshness::Reread => single_decision(&inner.store, key, audience),
        }
    }

    /// The renewal shared by checks that attach a session's token. `access` is the
    /// token read for `audience` at `now`. It is renewed when due, in its own
    /// task under the session's renewal lock and one of the shared permits,
    /// waiting no later than `deadline`.
    pub(crate) async fn freshen(
        &self,
        key: &SessionKey,
        live: &Live,
        audience: &str,
        access: &Access,
        now: std::time::Instant,
        deadline: Instant,
    ) -> Freshness {
        let inner = &self.inner;
        if live.external || now < access.renew_at(renew_before(&inner.config)) {
            return Freshness::Current;
        }
        // A caller never waits on the issuer while its token is still valid:
        // it uses that token while the issuer is being avoided after a
        // failure, or another caller is already renewing this session.
        let valid = access.expires_at > now;
        let held = if valid && access.retry_after.is_some_and(|after| after > now) {
            return Freshness::Current;
        } else {
            match live.renewal.clone().try_lock_owned() {
                Ok(guard) => Some(guard),
                Err(_) if valid => return Freshness::Current,
                Err(_) => None,
            }
        };
        // The renewal runs in its own task: if the gateway times the caller
        // out and its handler is dropped, the rotated refresh token is still
        // stored.
        let task = tokio::spawn(renew(
            inner.clone(),
            *key,
            audience.to_owned(),
            live.kind.clone(),
            live.renewal.clone(),
            held,
            deadline,
        ));
        match timeout_at(deadline, task).await {
            Ok(Err(error)) => {
                tracing::error!(panicked = error.is_panic(), "a session renewal task failed");
                Freshness::Failed
            }
            Ok(Ok(())) | Err(_) => Freshness::Reread,
        }
    }
}

/// What the shared renewal found for one audience's token.
#[derive(Debug)]
pub(crate) enum Freshness {
    /// The token read is the one to use.
    Current,
    /// A renewal ran, or the deadline passed while it ran: read the session's
    /// tokens again.
    Reread,
    /// The renewal task failed.
    Failed,
}

fn single_decision(store: &Store, key: &SessionKey, audience: &str) -> Decision {
    match store.checked_access(key, [audience]) {
        CheckedAccess::Gone => Decision::Expired,
        CheckedAccess::Missing => Decision::Refused,
        CheckedAccess::Present {
            now,
            grants: [access],
        } if access.expires_at > now => Decision::allow(Some(access.token)),
        CheckedAccess::Present { .. } => Decision::Unavailable,
    }
}

fn renew_before(config: &RuntimeConfig) -> Duration {
    Duration::from_secs(config.session.renew_before_seconds.get())
}

/// Hold the session's renewal lock (taking it when `held` is empty), then use
/// the token another caller already renewed, or renew it.
async fn renew<G: Grants>(
    inner: Arc<Inner<G>>,
    key: SessionKey,
    audience: String,
    kind: String,
    renewal: Arc<tokio::sync::Mutex<()>>,
    held: Option<OwnedMutexGuard<()>>,
    deadline: Instant,
) {
    let _held = match held {
        Some(guard) => guard,
        None => {
            #[cfg(test)]
            inner
                .lock_requests
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let Ok(guard) = timeout_at(deadline, renewal.lock_owned()).await else {
                return;
            };
            guard
        }
    };
    if Instant::now() < deadline {
        renew_locked(&inner, &key, &audience, &kind).await;
    }
}

async fn renew_locked<G: Grants>(inner: &Inner<G>, key: &SessionKey, audience: &str, kind: &str) {
    let store = &inner.store;
    let CheckedAccess::Present {
        now,
        grants: [access],
    } = store.checked_access(key, [audience])
    else {
        return;
    };
    if now < access.renew_at(renew_before(&inner.config)) {
        return;
    }
    if access.retry_after.is_some_and(|after| after > now) {
        return;
    }
    let Some(refresh_token) = store.refresh_token(key, audience) else {
        return;
    };
    let Ok(permit) = inner.refresh_permits.try_acquire() else {
        return;
    };
    let result = inner.grants.refresh(kind, &refresh_token, audience).await;
    drop(permit);
    match result {
        Ok(renewed) => {
            match store.apply_renewed(key, audience, renewed) {
                Ok(()) => {}
                Err(gone) => {
                    // The session ended during the renewal. The rotated
                    // refresh token would stay live at the issuer, so it goes
                    // to the revocation queue: the renewal lock and the
                    // refresh permit are not held for the issuer.
                    if let Some(rotated) = gone.refresh_token {
                        store.revoke_later(kind, vec![rotated]);
                    }
                }
            }
        }
        Err(GrantError::Refused) => {
            if let Some(session) = store.remove(key) {
                store.release(&session);
                record_ended(inner, &session).await;
            }
        }
        Err(GrantError::Unavailable) => {
            store.note_unavailable(key);
        }
    }
}

/// Audit a session the issuer ended. The session is already gone, so a
/// failure to record it is logged, never hidden behind an answer.
async fn record_ended<G>(inner: &Inner<G>, session: &crate::store::Session) {
    let Some(journal) = &inner.journal else {
        return;
    };
    let Ok(person) = journal.person_at(session.issuer(), session.subject()) else {
        tracing::error!("a person pseudonym could not be derived");
        return;
    };
    if let Err(error) = journal
        .record(
            Action::SessionEnded,
            session.kind(),
            Some(&person),
            Outcome::Refused,
        )
        .await
    {
        tracing::error!(%error, "a session end could not be audited");
    }
}

fn sign_in(original: &str) -> Decision {
    Decision::SignIn(format!(
        "{SIGN_IN_PATH}?return={}",
        percent_encode(original)
    ))
}

/// The one value of the named header, or `None` when it is absent. A repeated
/// or non-text header is `Err`.
pub(crate) fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

/// Whether a write to a module comes from the service's own page: the page
/// header exactly, an `Origin` equal to the public origin, and a
/// `Sec-Fetch-Site` of `same-origin` when present. A browser sends `Origin` on
/// every request that is not a GET or HEAD, so a write without one was
/// stripped on the way or did not come from a browser.
fn same_origin_page_call(headers: &HeaderMap, origin: &str) -> bool {
    single_header(headers, CLIENT_HEADER) == Ok(Some("page"))
        && single_header(headers, ORIGIN_HEADER) == Ok(Some(origin))
        && single_header(headers, FETCH_SITE_HEADER)
            .is_ok_and(|value| value.is_none_or(|v| v == "same-origin"))
}

/// Whether a call to a function comes from the service's own page: the page
/// header exactly, an `Origin` equal to the public origin when present, and a
/// `Sec-Fetch-Site` of `same-origin` when present. A cross-site request can
/// set neither a custom header nor its own `Origin` without a preflight the
/// service never answers.
fn function_entry(headers: &HeaderMap, origin: &str) -> bool {
    single_header(headers, CLIENT_HEADER) == Ok(Some("page")) && function_origin(headers, origin)
}

fn public_function_entry(method: &Method, headers: &HeaderMap, origin: &str) -> bool {
    matches!(
        single_header(headers, CLIENT_HEADER),
        Ok(None | Some("page"))
    ) && function_origin(headers, origin)
        && (*method == Method::GET
            || *method == Method::HEAD
            || headers.contains_key(ORIGIN_HEADER))
}

fn function_origin(headers: &HeaderMap, origin: &str) -> bool {
    single_header(headers, ORIGIN_HEADER).is_ok_and(|value| value.is_none_or(|v| v == origin))
        && single_header(headers, FETCH_SITE_HEADER)
            .is_ok_and(|value| value.is_none_or(|v| v == "same-origin"))
}

/// Who a page's function call comes from, as the host reads it: base64url
/// of the caller's JSON, with the person's allow-listed who-am-I claims.
fn caller_header(
    issuer: &str,
    subject: &str,
    kind: &str,
    claims: serde_json::Map<String, serde_json::Value>,
) -> String {
    let caller = serde_json::json!({
        "kind": "person",
        "via": "page",
        "person": {
            "subject": subject,
            "issuer": issuer,
            "signInKind": kind,
            "claims": claims,
        },
    });
    URL_SAFE_NO_PAD.encode(caller.to_string())
}

/// The call id doubles as a W3C trace id, which cannot be all zero bytes.
fn call_id_from_bytes(bytes: [u8; 16]) -> Option<String> {
    (bytes != [0; 16]).then(|| bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn random_call_id() -> Result<String, registry_platform_crypto::RandomTokenError> {
    loop {
        let encoded = registry_platform_crypto::random_base64url(16)?;
        let drawn = URL_SAFE_NO_PAD
            .decode(encoded)
            .expect("the random bytes are base64url");
        if let Some(id) = call_id_from_bytes(drawn.try_into().expect("16 random bytes")) {
            return Ok(id);
        }
    }
}

/// `bytes` random bytes from the operating system, as lower-case hex.
pub(crate) fn random_hex(
    bytes: usize,
) -> Result<String, registry_platform_crypto::RandomTokenError> {
    let drawn = URL_SAFE_NO_PAD
        .decode(random_token()?)
        .expect("a random token is base64url");
    Ok(drawn[..bytes]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// The one value of cookie `name` a request presents, when it presents
/// exactly one value of the shape this service issues.
pub(crate) fn session_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for pair in value.split(';') {
            let Some((candidate, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if candidate == name {
                if found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found.filter(|value| well_formed_token(value))
}

/// `target` without [`CHECK_PREFIX`], or `None` when it does not start with
/// `/check/`.
fn strip_check_prefix(target: &str) -> Option<&str> {
    let rest = target.strip_prefix(CHECK_PREFIX)?;
    rest.starts_with('/').then_some(rest)
}

/// Whether `path` (no query) is safe to match: no dot segment, empty segment,
/// backslash, semicolon, or percent-encoded `/`, `\`, `.`, `%` or NUL.
pub(crate) fn clean_path(path: &str) -> bool {
    let Some(segments) = path.strip_prefix('/') else {
        return false;
    };
    if path.contains('\\') {
        return false;
    }
    // `;` starts a path parameter some upstreams strip, and `%25` and `%00`
    // are double encoding and a NUL.
    if path.contains(';') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if ["%2f", "%5c", "%2e", "%25", "%00"]
        .iter()
        .any(|encoded| lower.contains(encoded))
    {
        return false;
    }
    let segments: Vec<&str> = segments.split('/').collect();
    segments.iter().enumerate().all(|(index, segment)| {
        *segment != "." && *segment != ".." && (!segment.is_empty() || index + 1 == segments.len())
    })
}

/// Percent-encode everything but the RFC 3986 unreserved characters.
pub(crate) fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

pub mod pass_door;
pub use pass_door::{pass_router, PASS_CHECK_PREFIX, PRODUCTS_PREFIX};
pub(crate) mod machine_door;
mod review_door;
pub use review_door::{review_router, REVIEW_CHECK_PREFIX, SOURCE_PREFIX};
#[cfg(test)]
#[path = "check/review_door_tests.rs"]
mod review_door_tests;

/// The router for the check listener: the check itself, `/healthz`, `/readyz`.
pub fn check_router<G: Grants>(checker: Checker<G>) -> Router {
    Router::new()
        .route("/healthz", get(healthy))
        .route("/readyz", get(readiness::<G>))
        .fallback(check_handler::<G>)
        .with_state(checker)
}

/// The check and pass listeners' answers as they leave: a 5xx goes out as
/// [`CARRIER_STATUS`] with its real status in [`SESSION_STATUS_HEADER`],
/// its body and other headers untouched, since Envoy's HTTP check client
/// drops a 5xx answer whole. Every other answer passes unchanged. Applied
/// with `axum::middleware::map_response` where the service builds the two
/// routers.
pub async fn carry_server_error(mut response: Response) -> Response {
    let status = response.status();
    if status.is_server_error() {
        *response.status_mut() =
            StatusCode::from_u16(CARRIER_STATUS).expect("the carrier status is a valid status");
        response.headers_mut().insert(
            HeaderName::from_static(SESSION_STATUS_HEADER),
            HeaderValue::from(status.as_u16()),
        );
    }
    response
}

async fn healthy() -> Response {
    let mut response = Response::new(Body::empty());
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Readiness stays 200, so a journal fault never takes the gateway out with
/// the service. Its body names the journal's state: `unavailable` while a
/// fault refuses function calls and swaps.
pub(crate) async fn readiness<G: Grants>(State(checker): State<Checker<G>>) -> Response {
    let journal = match &checker.inner.journal {
        Some(journal) => journal.state().await,
        None => "unavailable",
    };
    let mut response = axum::response::IntoResponse::into_response(axum::Json(
        serde_json::json!({"ready": true, "journal": journal}),
    ));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn check_handler<G: Grants>(State(checker): State<Checker<G>>, request: Request) -> Response {
    let target = request
        .uri()
        .path_and_query()
        .map_or("", |target| target.as_str());
    checker
        .decide(request.method(), target, request.headers())
        .await
        .into_response()
}

/// Helpers for the tests of the router served on the public listener.
#[cfg(test)]
pub(crate) mod testing {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use tower::ServiceExt;

    /// Whether `router` answers 404 for a `/check/...` request, as the public
    /// router must.
    pub(crate) async fn answers_404_for_check(router: Router) -> bool {
        let request = Request::builder()
            .uri("/check/api/registry/records")
            .body(Body::empty())
            .expect("request");
        router.oneshot(request).await.expect("response").status() == StatusCode::NOT_FOUND
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{header, HeaderValue, Request, StatusCode};
    use serde_json::{Map, Value};
    use tower::ServiceExt;

    use super::*;
    use crate::clock::{Clock, ManualClock};
    use crate::grants::fake::FakeIssuer;
    use crate::store::{random_token, Access, AudienceGrant, Session};
    use crate::wire::SOURCE_AUTHORIZATION_HEADER;

    pub(crate) const PERSON: &str = "https://api.example/person";
    const CASEWORK: &str = "https://casework.example/api";

    pub(crate) struct Reply {
        pub(crate) status: StatusCode,
        pub(crate) headers: HeaderMap,
        pub(crate) body: Vec<u8>,
    }

    impl Reply {
        pub(crate) fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .get(name)
                .map(|value| value.to_str().expect("ascii"))
        }

        fn json(&self) -> Value {
            serde_json::from_slice(&self.body).expect("json body")
        }

        /// The problem code of a refusal.
        pub(crate) fn code(&self) -> String {
            self.json()["code"]
                .as_str()
                .expect("a problem code")
                .to_owned()
        }

        pub(crate) fn authorization(&self) -> Option<HeaderValue> {
            self.headers.get(header::AUTHORIZATION).cloned()
        }
    }

    pub(crate) struct Harness {
        pub(crate) clock: Arc<ManualClock>,
        pub(crate) issuer: Arc<FakeIssuer>,
        pub(crate) store: Arc<Store>,
        pub(crate) config: Arc<RuntimeConfig>,
        pub(crate) checker: Checker<Arc<FakeIssuer>>,
        router: Router,
    }

    impl Harness {
        fn new() -> Self {
            Self::with_document(&crate::config::tests::document())
        }

        fn with_document(text: &str) -> Self {
            Self::build(text, None)
        }

        /// A harness whose service allows `limit` renewals in flight at once.
        fn with_refresh_limit(limit: usize) -> Self {
            Self::build(&crate::config::tests::document(), Some(limit))
        }

        fn build(text: &str, refresh_limit: Option<usize>) -> Self {
            Self::with_config(
                crate::config::tests::load(text).expect("config"),
                refresh_limit,
            )
        }

        fn with_config(config: RuntimeConfig, refresh_limit: Option<usize>) -> Self {
            let config = Arc::new(config);
            let clock = Arc::new(ManualClock::new());
            let issuer = FakeIssuer::new(clock.clone());
            let (ended, revoker) = crate::revoker::channel(16);
            tokio::spawn(revoker.run(issuer.clone()));
            let store = Arc::new(
                Store::new(clock.clone(), 100, 100)
                    .with_review_audience(config.review_audience())
                    .with_idle_lifetime(Duration::from_secs(config.session.idle_lifetime_seconds()))
                    .with_ended_sessions(ended),
            );
            let mut checker = Checker::new(config.clone(), store.clone(), issuer.clone());
            if let Some(limit) = refresh_limit {
                checker = checker.with_refresh_limit(limit);
            }
            Self {
                clock,
                issuer,
                store,
                config,
                router: check_router(checker.clone()),
                checker,
            }
        }

        /// A signed-in session of `kind` with a token for each audience of
        /// the kind, returning its cookie value.
        pub(crate) fn sign_in(&self, kind: &str) -> String {
            self.sign_in_with(kind, true)
        }

        fn sign_in_with(&self, kind: &str, refreshable: bool) -> String {
            self.sign_in_for(kind, refreshable, None, None)
        }

        /// A session whose tokens last `lifetime` instead of the issuer's.
        pub(crate) fn sign_in_short(&self, kind: &str, lifetime: Duration) -> String {
            self.sign_in_for(kind, true, Some(lifetime), None)
        }

        fn sign_in_for(
            &self,
            kind: &str,
            refreshable: bool,
            lifetime: Option<Duration>,
            person: Option<(String, Map<String, Value>)>,
        ) -> String {
            let cookie = random_token().expect("random");
            let audiences = self
                .config
                .audience_set(kind)
                .into_iter()
                .map(|audience| {
                    let (access_token, expires_at, refresh) = self.issuer.sign_in(audience);
                    AudienceGrant {
                        audience: audience.to_owned(),
                        access_token,
                        expires_at: lifetime
                            .map_or(expires_at, |lifetime| self.clock.now() + lifetime),
                        issued_at: self.clock.now(),
                        refresh_token: refreshable.then_some(refresh),
                    }
                })
                .collect();
            let lifetime = self.config.session.absolute_lifetime_seconds.get();
            let (subject, claims) =
                person.unwrap_or_else(|| (format!("subject-{cookie}"), Map::new()));
            let session = Session::new(
                kind.to_owned(),
                "https://id.example".to_owned(),
                subject,
                claims,
                audiences,
                self.clock.now() + Duration::from_secs(lifetime),
            );
            let _ = self
                .store
                .insert(&SessionKey::of_cookie(&cookie), session)
                .expect("room");
            cookie
        }

        pub(crate) fn cookie_header(&self, cookie: &str) -> String {
            format!("{SESSION_COOKIE}={cookie}")
        }

        /// The `Authorization` value the session holds for `audience`.
        pub(crate) fn bearer(&self, cookie: &str, audience: &str) -> HeaderValue {
            self.store
                .access(&SessionKey::of_cookie(cookie), audience)
                .expect("a token")
                .token
                .authorization_header_value()
        }

        pub(crate) async fn call(
            &self,
            method: &str,
            target: &str,
            headers: &[(&str, &str)],
        ) -> Reply {
            self.send(&self.router, method, target, headers).await
        }

        pub(crate) async fn send(
            &self,
            router: &Router,
            method: &str,
            target: &str,
            headers: &[(&str, &str)],
        ) -> Reply {
            let mut request = Request::builder().method(method).uri(target);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let request = request.body(Body::empty()).expect("request");
            reply(router.clone().oneshot(request).await.expect("response")).await
        }

        /// The pass listener's router over the same checker.
        pub(crate) fn pass_router(&self) -> Router {
            pass_router(self.checker.clone())
        }

        /// A request with the session cookie of `cookie`.
        async fn get(&self, cookie: &str, target: &str) -> Reply {
            let header = self.cookie_header(cookie);
            self.call("GET", target, &[("cookie", &header)]).await
        }
    }

    /// An audit sink a test can read and make fail.
    #[derive(Clone, Default)]
    pub(crate) struct AuditLines {
        lines: Arc<std::sync::Mutex<Vec<u8>>>,
        failing: Arc<std::sync::atomic::AtomicBool>,
        /// While set, a write waits until [`AuditLines::resume`].
        held: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }

    impl std::io::Write for AuditLines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let (held, resumed) = &*self.held;
            let mut waiting = held.lock().expect("held");
            while *waiting {
                waiting = resumed.wait(waiting).expect("held");
            }
            drop(waiting);
            if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::other("the audit sink is down"));
            }
            self.lines.lock().expect("lines").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl AuditLines {
        pub(crate) fn fail(&self) {
            self.failing
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }

        /// Hold every write until [`AuditLines::resume`].
        pub(crate) fn hold(&self) {
            *self.held.0.lock().expect("held") = true;
        }

        pub(crate) fn resume(&self) {
            *self.held.0.lock().expect("held") = false;
            self.held.1.notify_all();
        }

        /// Take writes again after [`AuditLines::fail`].
        pub(crate) fn heal(&self) {
            self.failing
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }

        pub(crate) fn text(&self) -> String {
            String::from_utf8(self.lines.lock().expect("lines").clone()).expect("utf-8")
        }

        /// The records of the response entries of `action`, in order.
        pub(crate) fn responses(&self, action: &str) -> Vec<Value> {
            self.text()
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).expect("json line"))
                .filter(|entry| entry["phase"] == "response" && entry["record"]["action"] == action)
                .map(|entry| entry["record"].clone())
                .collect()
        }

        pub(crate) fn journal(&self, config: &RuntimeConfig) -> Arc<Journal> {
            Arc::new(self.unshared_journal(config))
        }

        /// [`AuditLines::journal`] that opens a fresh writer over this sink
        /// once the one in use stops, at most once a second by `clock`.
        pub(crate) fn reopening_journal(
            &self,
            config: &RuntimeConfig,
            clock: Arc<ManualClock>,
        ) -> Arc<Journal> {
            let lines = self.clone();
            let open: crate::journal::OpenWriter = Arc::new(move || {
                let writer = registry_platform_audit::AuditWriter::from_line_sink_without_posture(
                    Box::new(lines.clone()),
                );
                Box::pin(async move { Ok(writer) })
            });
            Arc::new(self.unshared_journal(config).with_reopen(open, clock))
        }

        fn unshared_journal(&self, config: &RuntimeConfig) -> Journal {
            let writer = registry_platform_audit::AuditWriter::from_line_sink_without_posture(
                Box::new(self.clone()),
            );
            Journal::new(
                writer,
                registry_platform_audit::AuditProfile::unkeyed_dev_only().key_hasher(),
                &config.issuer.id,
                config
                    .sign_ins
                    .iter()
                    .map(|kind| (kind.id.as_str(), kind.client_id.as_str())),
            )
            .expect("journal")
        }
    }

    impl Harness {
        /// A harness over [`crate::config::functions_tests::with_function`],
        /// with `text` edited as given, auditing to `lines`.
        pub(crate) fn with_functions(text: &str, lines: &AuditLines) -> Self {
            let harness =
                Self::with_config(crate::config::tests::load(text).expect("config"), None);
            let journal = lines.journal(&harness.config);
            harness.journaling(journal)
        }

        /// [`Harness::with_functions`] whose journal reopens a stopped writer
        /// over `lines`, at most once a second by the harness clock.
        pub(crate) fn with_functions_reopening(text: &str, lines: &AuditLines) -> Self {
            let harness =
                Self::with_config(crate::config::tests::load(text).expect("config"), None);
            let journal = lines.reopening_journal(&harness.config, harness.clock.clone());
            harness.journaling(journal)
        }

        fn journaling(mut self, journal: Arc<Journal>) -> Self {
            self.checker =
                Checker::new(self.config.clone(), self.store.clone(), self.issuer.clone())
                    .with_journal(journal);
            self.router = check_router(self.checker.clone());
            self
        }

        /// Wait until every pass end handed to the journal is written.
        pub(crate) async fn ends_settled(&self) {
            self.checker
                .inner
                .ends
                .as_ref()
                .expect("a journal")
                .settled()
                .await;
        }

        /// A function call from the service's own page.
        pub(crate) async fn function(&self, cookie: &str, method: &str) -> Reply {
            let session = self.cookie_header(cookie);
            self.call(
                method,
                "/check/api/functions/renew",
                &[
                    ("cookie", &session),
                    ("registry-client", "page"),
                    ("origin", "https://app.example"),
                    ("sec-fetch-site", "same-origin"),
                ],
            )
            .await
        }
    }

    async fn reply(response: Response) -> Reply {
        let (parts, body) = response.into_parts();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: axum::body::to_bytes(body, 64 * 1024)
                .await
                .expect("body")
                .to_vec(),
        }
    }

    #[tokio::test]
    async fn an_ordinary_module_returns_one_bearer_and_strips_browser_credentials() {
        let harness = Harness::new();
        let cookie = harness.sign_in("staff");
        let cookie_header = harness.cookie_header(&cookie);
        let reply = harness
            .call(
                "GET",
                "/check/api/casework/v1/review-tasks",
                &[
                    ("cookie", &cookie_header),
                    ("authorization", "Bearer browser-input"),
                    (SOURCE_AUTHORIZATION_HEADER, "Bearer browser-source"),
                ],
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(
            reply.headers.get_all(header::AUTHORIZATION).iter().count(),
            1
        );
        assert_eq!(
            reply.authorization(),
            Some(harness.bearer(&cookie, CASEWORK))
        );
        assert!(!reply.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
        assert_eq!(
            reply.header("x-envoy-auth-headers-to-remove"),
            Some("cookie,registry-source-authorization")
        );
    }

    #[tokio::test]
    async fn source_selection_stops_at_the_check_before_renewal() {
        let document = include_str!("../tests/gateway/runtime.yaml");
        let generic = document.replace(
            "id: casework\n    product: casework\n",
            "id: review-compat\n",
        );
        for runtime in [document, &generic] {
            let harness = Harness::with_document(runtime);
            let generated = crate::gateway::generate(&harness.config).expect("gateway fragments");
            let fragment = generated
                .iter()
                .find(|file| file.name == "http-filters.yaml")
                .expect("HTTP filters");
            let filters = registry_platform_yaml::Reader::new(fragment.name)
                .scan(fragment.content.as_bytes())
                .expect("valid filters")
                .expect("filter document")
                .to_json_value();
            let patterns = filters
                .pointer("/2/typed_config/allowed_headers/patterns")
                .and_then(Value::as_array)
                .expect("authorization request allow-list");
            let forwarded = |name: &str| patterns.iter().any(|pattern| pattern["exact"] == name);
            let cookie = harness.sign_in("staff");
            let cookie_header = harness.cookie_header(&cookie);
            harness.clock.advance(Duration::from_secs(301));
            let mut admitted_upstreams = 0;
            let path = "/check/api/casework/v1/review-tasks";
            for selector in ["source-reader", ""] {
                let headers = [
                    ("cookie", cookie_header.as_str()),
                    (SOURCE_PROFILE_HEADER, selector),
                ];
                let forwarded_headers: Vec<_> = headers
                    .into_iter()
                    .filter(|(name, _)| forwarded(name))
                    .collect();
                let reply = harness.call("GET", path, &forwarded_headers).await;
                // Model Envoy dispatch: only a successful check admits the upstream.
                admitted_upstreams += usize::from(reply.status.is_success());
                assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
                assert!(!reply.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
                assert!(harness.issuer.refresh_resources().is_empty());
            }
            assert_eq!(admitted_upstreams, 0);

            let ordinary = harness.get(&cookie, path).await;
            assert_eq!(ordinary.status, StatusCode::OK);
            assert_eq!(
                ordinary.authorization(),
                Some(harness.bearer(&cookie, CASEWORK))
            );
            assert!(!ordinary.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
            assert_eq!(harness.issuer.refresh_resources(), [CASEWORK]);
        }
    }

    /// A module route is called by scripts that cannot follow a sign-in
    /// redirect, so it answers a problem, never a 3xx.
    #[tokio::test]
    async fn a_module_route_never_redirects() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let header = harness.cookie_header(&cookie);
        for method in ["GET", "POST", "PUT", "DELETE"] {
            for path in ["/check/api/registry/x", "/check/api/casework/x"] {
                let anonymous = harness.call(method, path, &[]).await;
                let signed_in = harness.call(method, path, &[("cookie", &header)]).await;
                for reply in [anonymous, signed_in] {
                    assert!(!reply.status.is_redirection(), "{method} {path}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_page_redirect_carries_the_answer_marker_and_an_allow_does_not() {
        let harness = Harness::new();
        let redirect = harness.call("GET", "/check/apply/", &[]).await;
        assert_eq!(redirect.status, StatusCode::FOUND);
        assert_eq!(
            redirect.header(ANSWER_MARKER_HEADER),
            Some(ANSWER_MARKER_VALUE)
        );
        let cookie = harness.sign_in("citizen");
        let header = harness.cookie_header(&cookie);
        let allowed = harness
            .call("GET", "/check/api/registry/x", &[("cookie", &header)])
            .await;
        assert_eq!(allowed.status, StatusCode::OK);
        assert!(allowed.header(ANSWER_MARKER_HEADER).is_none());
    }

    fn assert_problem(reply: &Reply, status: StatusCode, code: &str) {
        assert_eq!(reply.status, status);
        assert_eq!(
            reply.header("content-type"),
            Some("application/problem+json")
        );
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        assert!(reply.header("location").is_none());
        assert!(reply.authorization().is_none());
        let body = reply.json();
        assert_eq!(body["code"], code);
        assert_eq!(body["status"], status.as_u16());
        let suffix = code.strip_prefix("session.").expect("a session code");
        assert_eq!(
            body["type"],
            format!("https://id.registrystack.org/problems/registry-platform/session/{suffix}")
        );
        assert_eq!(
            reply.header(ANSWER_MARKER_HEADER),
            Some(ANSWER_MARKER_VALUE)
        );
        assert!(body["title"]
            .as_str()
            .is_some_and(|value| !value.is_empty()));
    }

    /// A module call is allowed with a bearer token and loses its cookie; a
    /// page call carries no token and loses its cookie and any `Authorization`.
    fn assert_allowed(reply: &Reply) {
        assert_eq!(reply.status, StatusCode::OK);
        let removed = if reply.authorization().is_some() {
            "cookie,registry-source-authorization"
        } else {
            "cookie,authorization,registry-source-authorization"
        };
        assert_eq!(
            reply.header("x-envoy-auth-headers-to-remove"),
            Some(removed)
        );
    }

    // Step 1: the path is clean before anything is matched.

    #[test]
    fn the_check_prefix_is_stripped_only_at_a_segment_boundary() {
        assert_eq!(strip_check_prefix("/check/api/x?a=1"), Some("/api/x?a=1"));
        assert_eq!(strip_check_prefix("/check/"), Some("/"));
        assert_eq!(strip_check_prefix("/check"), None);
        assert_eq!(strip_check_prefix("/checkout/api/"), None);
        assert_eq!(strip_check_prefix("/api/registry/"), None);
        assert_eq!(strip_check_prefix(""), None);
    }

    #[test]
    fn a_path_with_a_dot_segment_or_an_encoded_separator_is_not_clean() {
        for clean in [
            "/api/registry/records/1",
            "/api/.hidden/x",
            "/api/v1.2/x",
            "/",
        ] {
            assert!(clean_path(clean), "{clean}");
        }
        for unclean in [
            "/api/./x",
            "/api/../x",
            "/api/x/..",
            "/api/x/.",
            "/api//x",
            "//api/x",
            "/api\\x",
            "/api/%2f/x",
            "/api/%2F/x",
            "/api/a%2Fb",
            "/api/%5c/x",
            "/api/%5C/x",
            "/api/%2e/x",
            "/api/%2E%2e/x",
            "/api/.%2e/x",
            "/api/..;/x",
            "/api/a;b/x",
            "/api/%00/x",
            "/api/a%00",
            "/api/%252e/x",
            "/api/%25/x",
        ] {
            assert!(!clean_path(unclean), "{unclean}");
        }
    }

    #[test]
    fn percent_encoding_keeps_only_unreserved_characters() {
        assert_eq!(percent_encode("AZaz09-._~"), "AZaz09-._~");
        assert_eq!(
            percent_encode("/apply/form?a=1&b=%C3%A9"),
            "%2Fapply%2Fform%3Fa%3D1%26b%3D%25C3%25A9"
        );
        assert_eq!(percent_encode("é "), "%C3%A9%20");
    }

    #[tokio::test]
    async fn an_unclean_path_is_refused_before_any_matching() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        for target in [
            "/check/api/registry/../casework/x",
            "/check/api/registry/./x",
            "/check/api/registry//x",
            "/check/api/registry/%2f/x",
            "/check/api/registry/%2F/x",
            "/check/api/registry/%5c/x",
            "/check/api/registry/%5C/x",
            "/check/api/registry/%2e%2e/x",
            "/check/api/registry/%2E/x",
            "/check/apply/../staff/",
            "/check/api/registry/..;/casework/x",
            "/check/api/registry/%00",
            "/check/api/registry/%252e%252e/x",
        ] {
            let reply = harness.get(&cookie, target).await;
            assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
        }
    }

    #[tokio::test]
    async fn a_target_without_the_check_prefix_is_refused() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        for target in [
            "/api/registry/records",
            "/check",
            "/checkout/api/registry/x",
        ] {
            let reply = harness.get(&cookie, target).await;
            assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
        }
    }

    // Step 2: longest prefix over modules and pages.

    #[tokio::test]
    async fn a_path_that_matches_no_prefix_is_refused() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        for target in [
            "/check/unknown/x",
            "/check/api/registry",
            "/check/session/sign-in",
            "/check/",
        ] {
            let reply = harness.get(&cookie, target).await;
            assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
        }
        let reply = harness.call("GET", "/check/unknown/x", &[]).await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
    }

    #[tokio::test]
    async fn the_longest_prefix_decides_between_a_module_and_a_page() {
        let text = crate::config::tests::document().replace(
            "pages:\n",
            "pages:\n  - prefix: /api/casework/docs/\n    signIn: staff\n",
        );
        let harness = Harness::with_document(&text);
        let cookie = harness.sign_in("staff");
        let module = harness.get(&cookie, "/check/api/casework/tasks").await;
        assert_allowed(&module);
        assert!(module.authorization().is_some());
        let page = harness
            .get(&cookie, "/check/api/casework/docs/a.html")
            .await;
        assert_allowed(&page);
        assert!(page.authorization().is_none());
    }

    // Step 3: cross-site defence.

    #[tokio::test]
    async fn a_write_to_a_module_needs_the_page_header_and_a_same_origin_request() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let session = harness.cookie_header(&cookie);
        let post = |extra: Vec<(&'static str, &'static str)>| {
            let session = session.clone();
            let harness = &harness;
            async move {
                let mut headers = vec![("cookie", session.as_str())];
                headers.extend(extra);
                harness
                    .call("POST", "/check/api/registry/records", &headers)
                    .await
            }
        };
        assert_problem(
            &post(vec![]).await,
            StatusCode::FORBIDDEN,
            "session.refused",
        );
        for wrong in ["Page", "page ", "other", ""] {
            assert_problem(
                &post(vec![("registry-client", wrong)]).await,
                StatusCode::FORBIDDEN,
                "session.refused",
            );
        }
        assert_problem(
            &post(vec![
                ("registry-client", "page"),
                ("origin", "https://evil.example"),
            ])
            .await,
            StatusCode::FORBIDDEN,
            "session.refused",
        );
        assert_problem(
            &post(vec![("registry-client", "page"), ("origin", "null")]).await,
            StatusCode::FORBIDDEN,
            "session.refused",
        );
        for site in ["cross-site", "same-site", "none", "Same-Origin"] {
            assert_problem(
                &post(vec![("registry-client", "page"), ("sec-fetch-site", site)]).await,
                StatusCode::FORBIDDEN,
                "session.refused",
            );
        }
        // A browser sends Origin on every write, so a write without one was
        // stripped by the gateway or did not come from a browser.
        assert_problem(
            &post(vec![("registry-client", "page")]).await,
            StatusCode::FORBIDDEN,
            "session.refused",
        );
        assert_problem(
            &post(vec![
                ("registry-client", "page"),
                ("sec-fetch-site", "same-origin"),
            ])
            .await,
            StatusCode::FORBIDDEN,
            "session.refused",
        );
        let allowed = post(vec![
            ("registry-client", "page"),
            ("origin", "https://app.example"),
            ("sec-fetch-site", "same-origin"),
        ])
        .await;
        assert_allowed(&allowed);
        assert_eq!(
            allowed.authorization(),
            Some(harness.bearer(&cookie, PERSON))
        );
    }

    #[tokio::test]
    async fn a_repeated_cross_site_header_is_refused() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let session = harness.cookie_header(&cookie);
        let reply = harness
            .call(
                "DELETE",
                "/check/api/registry/records/1",
                &[
                    ("cookie", &session),
                    ("registry-client", "page"),
                    ("origin", "https://app.example"),
                    ("origin", "https://app.example"),
                ],
            )
            .await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
    }

    #[tokio::test]
    async fn a_read_of_a_module_needs_no_cross_site_headers() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        for method in ["GET", "HEAD"] {
            let session = harness.cookie_header(&cookie);
            let reply = harness
                .call(
                    method,
                    "/check/api/registry/records",
                    &[("cookie", &session)],
                )
                .await;
            assert_allowed(&reply);
        }
    }

    #[tokio::test]
    async fn pages_accept_only_get_and_head() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let session = harness.cookie_header(&cookie);
        for method in ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"] {
            let reply = harness
                .call(
                    method,
                    "/check/apply/form",
                    &[("cookie", &session), ("registry-client", "page")],
                )
                .await;
            assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
        }
        for method in ["GET", "HEAD"] {
            let reply = harness
                .call(method, "/check/apply/form", &[("cookie", &session)])
                .await;
            assert_allowed(&reply);
        }
    }

    // Step 4: the session cookie.

    #[tokio::test]
    async fn a_module_call_without_a_session_is_401_with_no_location() {
        let harness = Harness::new();
        let reply = harness
            .call("GET", "/check/api/registry/records", &[])
            .await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
    }

    #[tokio::test]
    async fn a_page_without_a_session_is_sent_to_sign_in_with_its_return_path() {
        let harness = Harness::new();
        let reply = harness
            .call("GET", "/check/apply/form?a=1&b=%C3%A9", &[])
            .await;
        assert_eq!(reply.status, StatusCode::FOUND);
        assert_eq!(
            reply.header("location"),
            Some("/session/sign-in?return=%2Fapply%2Fform%3Fa%3D1%26b%3D%25C3%25A9")
        );
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        assert!(reply.authorization().is_none());
    }

    #[tokio::test]
    async fn an_unknown_repeated_or_malformed_cookie_is_no_session() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let name = SESSION_COOKIE;
        let good = format!("{name}={cookie}");
        let unknown = format!("{name}={}", random_token().expect("random"));
        let malformed = format!("{name}=<script>");
        let short = format!("{name}={}", &cookie[..42]);
        let repeated = format!("{good}; {good}");
        let wrong_name = format!("registry-session={cookie}");
        for header in [&unknown, &malformed, &short, &repeated, &wrong_name] {
            let reply = harness
                .call("GET", "/check/api/registry/records", &[("cookie", header)])
                .await;
            assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        }
        let two_headers = harness
            .call(
                "GET",
                "/check/api/registry/records",
                &[("cookie", &good), ("cookie", &good)],
            )
            .await;
        assert_problem(&two_headers, StatusCode::UNAUTHORIZED, "session.expired");
        let among_others = format!("a=1; {good}; b=2");
        let reply = harness
            .call(
                "GET",
                "/check/api/registry/records",
                &[("cookie", &among_others)],
            )
            .await;
        assert_allowed(&reply);
    }

    #[tokio::test]
    async fn a_session_past_its_absolute_deadline_is_over_and_removed() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let lifetime = harness.config.session.absolute_lifetime_seconds.get();
        harness.clock.advance(Duration::from_secs(lifetime));
        let module = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(&module, StatusCode::UNAUTHORIZED, "session.expired");
        assert!(harness
            .store
            .live(&SessionKey::of_cookie(&cookie))
            .is_none());
        let page = harness.get(&cookie, "/check/apply/form").await;
        assert_eq!(page.status, StatusCode::FOUND);
    }

    #[tokio::test]
    async fn development_accepts_the_host_only_session_cookie() {
        let harness = Harness::with_document(&crate::config::tests::development());
        let cookie = harness.sign_in("citizen");
        let reply = harness
            .call(
                "GET",
                "/check/api/registry/records",
                &[("cookie", &format!("__Host-registry-session={cookie}"))],
            )
            .await;
        assert_allowed(&reply);
        let reply = harness
            .call(
                "GET",
                "/check/api/registry/records",
                &[("cookie", &format!("registry-session={cookie}"))],
            )
            .await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
    }

    // Step 5: pages.

    #[tokio::test]
    async fn a_page_wants_a_session_of_its_own_kind() {
        let harness = Harness::new();
        let citizen = harness.sign_in("citizen");
        let staff = harness.sign_in("staff");
        let own = harness.get(&citizen, "/check/apply/form").await;
        assert_allowed(&own);
        assert!(own.authorization().is_none());
        let other = harness.get(&staff, "/check/apply/form?x=1").await;
        assert_eq!(other.status, StatusCode::FOUND);
        assert_eq!(
            other.header("location"),
            Some("/session/sign-in?return=%2Fapply%2Fform%3Fx%3D1")
        );
        let other = harness.get(&citizen, "/check/staff/").await;
        assert_eq!(other.status, StatusCode::FOUND);
        assert_allowed(&harness.get(&staff, "/check/staff/").await);
    }

    // Step 6: modules.

    #[tokio::test]
    async fn a_module_call_carries_the_token_of_its_audience() {
        let harness = Harness::new();
        let staff = harness.sign_in("staff");
        let registry = harness.get(&staff, "/check/api/registry/records").await;
        let documents = harness.get(&staff, "/check/api/documents/slots").await;
        let casework = harness.get(&staff, "/check/api/casework/tasks").await;
        for reply in [&registry, &documents, &casework] {
            assert_allowed(reply);
        }
        // Two modules in the person audience share one token.
        assert_eq!(
            registry.authorization(),
            Some(harness.bearer(&staff, PERSON))
        );
        assert_eq!(registry.authorization(), documents.authorization());
        assert_eq!(
            casework.authorization(),
            Some(harness.bearer(&staff, CASEWORK))
        );
        assert_ne!(registry.authorization(), casework.authorization());
        assert_eq!(harness.issuer.refresh_calls(), 0);
    }

    #[tokio::test]
    async fn a_kind_that_may_not_call_a_module_is_refused() {
        let harness = Harness::new();
        let citizen = harness.sign_in("citizen");
        let reply = harness.get(&citizen, "/check/api/casework/tasks").await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
        assert_eq!(harness.issuer.refresh_calls(), 0);
    }

    #[tokio::test]
    async fn a_token_with_more_than_the_renewal_span_left_is_used_as_it_is() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        // 300 second tokens and a 60 second span: 61 seconds left.
        harness.clock.advance(Duration::from_secs(239));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_allowed(&reply);
        assert_eq!(harness.issuer.refresh_calls(), 0);
        // Exactly the span left: renew.
        harness.clock.advance(Duration::from_secs(1));
        let old = harness.bearer(&cookie, PERSON);
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_allowed(&reply);
        assert_eq!(harness.issuer.refresh_calls(), 1);
        assert_ne!(reply.authorization(), Some(old));
        assert_eq!(reply.authorization(), Some(harness.bearer(&cookie, PERSON)));
    }

    #[tokio::test]
    async fn a_page_never_renews() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        harness.clock.advance(Duration::from_secs(250));
        assert_allowed(&harness.get(&cookie, "/check/apply/form").await);
        assert_eq!(harness.issuer.refresh_calls(), 0);
    }

    /// Spawn a GET of `target` with the session cookie, answered on its own
    /// task so the caller can hold the issuer's gate meanwhile.
    fn spawn_get(
        harness: &Harness,
        cookie: &str,
        target: &str,
    ) -> tokio::task::JoinHandle<Response> {
        let router = harness.router.clone();
        let request = Request::builder()
            .uri(target)
            .header("cookie", harness.cookie_header(cookie))
            .body(Body::empty())
            .expect("request");
        tokio::spawn(async move { router.oneshot(request).await.expect("response") })
    }

    /// Wait until `count` renewals have reached the session's renewal lock, so
    /// a test opens the issuer's gate only when every waiter is queued.
    async fn until_waiting(harness: &Harness, count: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while harness
                .checker
                .inner
                .lock_requests
                .load(std::sync::atomic::Ordering::SeqCst)
                < count
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the waiters reached the renewal lock");
    }

    #[tokio::test]
    async fn five_concurrent_checks_with_an_expired_token_make_one_refresh_and_all_get_the_new_token(
    ) {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let old = harness.bearer(&cookie, PERSON);
        harness.clock.advance(Duration::from_secs(301));
        harness.issuer.close_gate();
        let handles: Vec<_> = (0..5)
            .map(|_| spawn_get(&harness, &cookie, "/check/api/registry/records"))
            .collect();
        harness.issuer.refresh_started().await;
        // One check holds the lock at the issuer's gate, and the other four are
        // queued on it.
        until_waiting(&harness, 4).await;
        harness.issuer.open_gate();
        let mut tokens = Vec::new();
        for handle in handles {
            let reply = reply(handle.await.expect("task")).await;
            assert_allowed(&reply);
            tokens.push(reply.authorization().expect("token"));
        }
        assert_eq!(harness.issuer.refresh_calls(), 1);
        assert!(tokens.iter().all(|token| *token == tokens[0]));
        assert_ne!(tokens[0], old);
        assert_eq!(tokens[0], harness.bearer(&cookie, PERSON));
    }

    #[tokio::test]
    async fn a_valid_token_is_allowed_at_once_while_a_renewal_hangs() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let old = harness.bearer(&cookie, PERSON);
        harness.clock.advance(Duration::from_secs(250));
        harness.issuer.close_gate();
        let first = spawn_get(&harness, &cookie, "/check/api/registry/records");
        harness.issuer.refresh_started().await;
        for _ in 0..10 {
            let reply = tokio::time::timeout(
                Duration::from_secs(2),
                harness.get(&cookie, "/check/api/registry/records"),
            )
            .await
            .expect("a valid token is not held up by the renewal");
            assert_allowed(&reply);
            assert_eq!(reply.authorization(), Some(old.clone()));
        }
        // No task piled up behind the hung renewal.
        assert_eq!(harness.issuer.refresh_calls(), 1);
        harness.issuer.open_gate();
        let reply = reply(first.await.expect("task")).await;
        assert_allowed(&reply);
        assert_ne!(reply.authorization(), Some(old));
    }

    #[tokio::test]
    async fn renewal_backs_off_after_the_issuer_is_unreachable_and_doubles_to_a_minute() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        harness.issuer.set_unavailable(true);
        harness.clock.advance(Duration::from_secs(250));
        let old = harness.bearer(&cookie, PERSON);
        let check = || harness.get(&cookie, "/check/api/registry/records");
        for _ in 0..4 {
            let reply = check().await;
            assert_allowed(&reply);
            assert_eq!(reply.authorization(), Some(old.clone()));
        }
        assert_eq!(harness.issuer.refresh_calls(), 1);
        // 5 seconds, then 10, then 20.
        for (waited, calls) in [(4, 1), (1, 2), (9, 2), (1, 3), (19, 3), (1, 4)] {
            harness.clock.advance(Duration::from_secs(waited));
            assert_allowed(&check().await);
            assert_eq!(harness.issuer.refresh_calls(), calls, "after {waited} s");
        }
        // The last failure, at 285 s, set a 40 s backoff. Past the token's
        // expiry at 300 s the backoff still holds: 503 at once, with no call to
        // the issuer, until it ends at 325 s.
        for (waited, calls) in [(20, 4), (10, 4), (10, 5)] {
            harness.clock.advance(Duration::from_secs(waited));
            assert_problem(
                &check().await,
                StatusCode::SERVICE_UNAVAILABLE,
                "session.unavailable",
            );
            assert_eq!(harness.issuer.refresh_calls(), calls, "after {waited} s");
        }
    }

    #[test]
    fn the_backoff_doubles_from_five_seconds_to_at_most_sixty_and_a_renewal_clears_it() {
        let harness_clock = Arc::new(ManualClock::new());
        let store = Store::new(harness_clock.clone(), 4, 4);
        let issuer = FakeIssuer::new(harness_clock.clone());
        let (access_token, expires_at, refresh) = issuer.sign_in(PERSON);
        let session = Session::new(
            "citizen".to_owned(),
            "https://id.example".to_owned(),
            "p".to_owned(),
            Map::new(),
            vec![AudienceGrant {
                audience: PERSON.to_owned(),
                access_token,
                expires_at,
                issued_at: harness_clock.now(),
                refresh_token: Some(refresh),
            }],
            harness_clock.now() + Duration::from_secs(3600),
        );
        let _ = store
            .insert(&SessionKey::of_cookie("c"), session)
            .expect("room");
        assert!(store
            .access(&SessionKey::of_cookie("c"), PERSON)
            .expect("access")
            .retry_after
            .is_none());
        for seconds in [5, 10, 20, 40, 60, 60, 60] {
            store.note_unavailable(&SessionKey::of_cookie("c"));
            let retry_after = store
                .access(&SessionKey::of_cookie("c"), PERSON)
                .expect("access")
                .retry_after;
            assert_eq!(
                retry_after,
                Some(harness_clock.now() + Duration::from_secs(seconds))
            );
        }
        let renewed = crate::grants::Renewed {
            access_token: BearerToken::new("renewed-token").expect("token"),
            expires_at: harness_clock.now() + Duration::from_secs(300),
            refresh_token: None,
        };
        store
            .apply_renewed(&SessionKey::of_cookie("c"), PERSON, renewed)
            .expect("stored");
        assert!(store
            .access(&SessionKey::of_cookie("c"), PERSON)
            .expect("access")
            .retry_after
            .is_none());
    }

    #[tokio::test]
    async fn no_more_than_the_refresh_limit_renew_at_once_and_the_rest_use_their_valid_token() {
        let harness = Harness::with_refresh_limit(1);
        let first = harness.sign_in("citizen");
        let second = harness.sign_in("citizen");
        let old = harness.bearer(&second, PERSON);
        harness.clock.advance(Duration::from_secs(250));
        harness.issuer.close_gate();
        let held = spawn_get(&harness, &first, "/check/api/registry/records");
        harness.issuer.refresh_started().await;
        let reply = tokio::time::timeout(
            Duration::from_secs(2),
            harness.get(&second, "/check/api/registry/records"),
        )
        .await
        .expect("answered without the issuer");
        assert_allowed(&reply);
        assert_eq!(reply.authorization(), Some(old));
        assert_eq!(harness.issuer.refresh_calls(), 1);
        harness.issuer.open_gate();
        assert_allowed(&reply_of(held).await);
    }

    async fn reply_of(handle: tokio::task::JoinHandle<Response>) -> Reply {
        reply(handle.await.expect("task")).await
    }

    #[tokio::test]
    async fn a_session_past_its_deadline_while_waiting_for_the_renewal_lock_is_expired() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        harness.clock.advance(Duration::from_secs(301));
        harness.issuer.close_gate();
        let holder = spawn_get(&harness, &cookie, "/check/api/registry/records");
        harness.issuer.refresh_started().await;
        let waiter = spawn_get(&harness, &cookie, "/check/api/registry/records");
        until_waiting(&harness, 1).await;
        let lifetime = harness.config.session.absolute_lifetime_seconds.get();
        harness.clock.advance(Duration::from_secs(lifetime));
        harness.issuer.open_gate();
        assert_problem(
            &reply_of(waiter).await,
            StatusCode::UNAUTHORIZED,
            "session.expired",
        );
        let _ = holder.await;
    }

    #[test]
    fn a_token_is_due_at_the_smaller_of_the_span_and_half_its_lifetime() {
        let clock = ManualClock::new();
        let issued_at = clock.now();
        let access = |lifetime: u64| Access {
            token: BearerToken::new("token-value").expect("token"),
            expires_at: issued_at + Duration::from_secs(lifetime),
            issued_at,
            retry_after: None,
        };
        let span = Duration::from_secs(60);
        assert_eq!(
            access(300).renew_at(span),
            issued_at + Duration::from_secs(240)
        );
        assert_eq!(
            access(120).renew_at(span),
            issued_at + Duration::from_secs(60)
        );
        assert_eq!(
            access(60).renew_at(span),
            issued_at + Duration::from_secs(30)
        );
    }

    #[tokio::test]
    async fn a_short_lived_token_is_renewed_at_half_its_lifetime_not_on_every_call() {
        let harness = Harness::new();
        let cookie = harness.sign_in_short("citizen", Duration::from_secs(60));
        harness.clock.advance(Duration::from_secs(29));
        assert_allowed(&harness.get(&cookie, "/check/api/registry/records").await);
        assert_eq!(harness.issuer.refresh_calls(), 0);
        harness.clock.advance(Duration::from_secs(1));
        assert_allowed(&harness.get(&cookie, "/check/api/registry/records").await);
        assert_eq!(harness.issuer.refresh_calls(), 1);
    }

    /// Wait until the issuer has been asked `count` times to revoke.
    async fn until_revoked(harness: &Harness, count: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while harness.issuer.revoke_calls() < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the revocations reached the issuer");
    }

    #[tokio::test]
    async fn sessions_that_expire_without_a_sign_out_have_their_refresh_tokens_revoked() {
        let harness = Harness::new();
        let absolute = harness.sign_in("citizen");
        let idle = harness.sign_in("citizen");
        let absolute_token = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&absolute), PERSON)
            .expect("refresh");
        let idle_token = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&idle), PERSON)
            .expect("refresh");
        // One session is used once and then left idle. The other keeps being
        // used until its absolute deadline.
        let idle_lifetime = harness.config.session.idle_lifetime_seconds();
        harness.clock.advance(Duration::from_secs(1000));
        assert!(harness
            .store
            .live(&SessionKey::of_cookie(&absolute))
            .is_some());
        harness
            .clock
            .advance(Duration::from_secs(idle_lifetime - 1000));
        assert!(
            harness.store.live(&SessionKey::of_cookie(&idle)).is_none(),
            "idle for its lifetime"
        );
        until_revoked(&harness, 1).await;
        assert!(harness.issuer.family_revoked(&idle_token));
        assert!(!harness.issuer.family_revoked(&absolute_token));
        while harness
            .store
            .live(&SessionKey::of_cookie(&absolute))
            .is_some()
        {
            harness.clock.advance(Duration::from_secs(1000));
        }
        until_revoked(&harness, 2).await;
        assert!(harness.issuer.family_revoked(&absolute_token));
    }

    #[tokio::test]
    async fn a_refused_renewal_revokes_the_refresh_tokens_of_the_other_audiences() {
        let harness = Harness::new();
        let cookie = harness.sign_in("staff");
        let person = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
            .expect("refresh");
        let casework = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), CASEWORK)
            .expect("refresh");
        harness
            .issuer
            .revoke("staff", &person)
            .await
            .expect("revoked");
        harness.clock.advance(Duration::from_secs(250));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !harness.issuer.family_revoked(&casework) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the other audience's family was revoked");
    }

    #[tokio::test]
    async fn a_page_allow_removes_the_browsers_authorization_and_cookie_headers() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let page = harness.get(&cookie, "/check/apply/form").await;
        assert_eq!(
            page.header("x-envoy-auth-headers-to-remove"),
            Some("cookie,authorization,registry-source-authorization")
        );
        assert!(page.authorization().is_none());
        let module = harness.get(&cookie, "/check/api/registry/records").await;
        assert_eq!(
            module.header("x-envoy-auth-headers-to-remove"),
            Some("cookie,registry-source-authorization")
        );
        assert!(module.authorization().is_some());
    }

    #[tokio::test]
    async fn a_cross_site_request_to_a_module_is_refused_for_every_method() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let session = harness.cookie_header(&cookie);
        for method in ["GET", "POST", "DELETE"] {
            let reply = harness
                .call(
                    method,
                    "/check/api/registry/records",
                    &[
                        ("cookie", &session),
                        ("registry-client", "page"),
                        ("sec-fetch-site", "cross-site"),
                    ],
                )
                .await;
            assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
        }
        let repeated = harness
            .call(
                "GET",
                "/check/api/registry/records",
                &[
                    ("cookie", &session),
                    ("sec-fetch-site", "same-origin"),
                    ("sec-fetch-site", "cross-site"),
                ],
            )
            .await;
        assert_problem(&repeated, StatusCode::FORBIDDEN, "session.refused");
        for site in ["same-origin", "same-site", "none"] {
            let reply = harness
                .call(
                    "GET",
                    "/check/api/registry/records",
                    &[("cookie", &session), ("sec-fetch-site", site)],
                )
                .await;
            assert_allowed(&reply);
        }
    }

    /// The process-wide log buffer. A subscriber installed for the whole process
    /// keeps every callsite enabled, so what a test asserts on does not depend on
    /// which tests ran beside it. The values a test asserts the logs lack are
    /// random per test, so other tests' lines cannot match them.
    pub(crate) fn captured_logs() -> String {
        static BUFFER: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<Vec<u8>>>> =
            std::sync::OnceLock::new();
        #[derive(Clone)]
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("sink").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = BUFFER.get_or_init(|| {
            let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let sink = Sink(buffer.clone());
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(move || sink.clone())
                .finish();
            tracing::subscriber::set_global_default(subscriber).expect("one global subscriber");
            buffer
        });
        String::from_utf8(buffer.lock().expect("logs").clone()).expect("utf8")
    }

    fn functions() -> String {
        crate::config::functions_tests::with_function()
    }

    fn pass_of(reply: &Reply) -> &str {
        reply.header("registry-call-pass").expect("a call pass")
    }

    #[tokio::test]
    async fn unsigned_public_page_and_function_do_not_inherit_the_cookie() {
        let lines = AuditLines::default();
        let runtime = crate::config::functions_tests::with_public_function().replace(
            "pages:\n",
            "    signed:\n      prefix: /api/functions/signed\n      callers: {page: {signIns: [citizen]}}\npages:\n  - prefix: /find/\n    public: true\n",
        );
        let harness = Harness::with_functions(&runtime, &lines);
        let traceparent = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01";
        let cookie = harness.cookie_header(&harness.sign_in("citizen"));
        let public_path = "/check/api/functions/renew";
        let signed_path = "/check/api/functions/signed";
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/caller-headers.json")).unwrap();
        let public = &fixture["public"];
        let reply = harness.call("GET", "/check/find/business", &[]).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.authorization(), None);
        assert_eq!(reply.header("location"), None);
        assert_eq!(
            harness
                .call("POST", "/check/find/business", &[])
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        let outside = harness
            .call(
                "POST",
                public_path,
                &[
                    ("registry-client", "page"),
                    ("origin", "https://other.example"),
                ],
            )
            .await;
        assert_problem(&outside, StatusCode::FORBIDDEN, "session.refused");
        assert_eq!(outside.header("registry-call-id"), None);
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let reply = harness.call(method, public_path, &[]).await;
            assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
            assert_eq!(reply.header("registry-call-pass"), None);
        }
        for headers in [
            vec![
                ("registry-client", "page"),
                ("origin", "https://app.example"),
            ],
            vec![
                ("registry-client", "page"),
                ("origin", "https://app.example"),
                ("cookie", &cookie),
                ("traceparent", traceparent),
                ("authorization", "Bearer visitor-supplied"),
            ],
        ] {
            let reply = harness.call("POST", public_path, &headers).await;
            assert_eq!(reply.status, StatusCode::OK);
            assert_eq!(reply.authorization(), None);
            assert_ne!(reply.header("traceparent"), Some(traceparent));
            assert_eq!(
                reply.header("registry-call-caller"),
                public["header"].as_str()
            );
            let caller: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(reply.header("registry-call-caller").expect("caller"))
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(caller, public["decoded"]);
            let crate::pass::Lookup::Live(pass) = harness.checker.passes().lookup(pass_of(&reply))
            else {
                panic!("expected a live public pass");
            };
            assert!(pass.as_caller.is_empty());
            assert_eq!(pass.as_service.as_ref().expect("service").role, "lookup");
        }
        let signed = harness
            .call("POST", signed_path, &[("registry-client", "page")])
            .await;
        assert_problem(&signed, StatusCode::UNAUTHORIZED, "session.expired");
        let signed = harness
            .call(
                "POST",
                signed_path,
                &[("registry-client", "page"), ("cookie", &cookie)],
            )
            .await;
        assert_eq!(signed.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn unsigned_public_admission_uses_a_separate_bucket_and_audit_counts() {
        let lines = AuditLines::default();
        let runtime = crate::config::functions_tests::with_public_function()
            .replace("pages:\n", "pages:\n  - prefix: /find/\n    public: true\n")
            .replace(
                "\nsignIns:\n",
                "\nrateLimits:\n  globalSignIn: {requestsPerMinute: 1, burst: 3}\n  globalPublic: {requestsPerMinute: 1, burst: 2}\nsignIns:\n",
            );
        let harness = Harness::with_functions(&runtime, &lines);
        let route = "/check/api/functions/renew";
        for _ in 0..2 {
            let reply = harness
                .call(
                    "GET",
                    &format!("{route}?query=visitor-input"),
                    &[
                        ("registry-client", "page"),
                        ("user-agent", "visitor-agent"),
                        ("x-forwarded-for", "192.0.2.55"),
                    ],
                )
                .await;
            assert_eq!(reply.status, StatusCode::OK);
            harness.checker.passes().release_with(
                pass_of(&reply),
                crate::pass::Release {
                    status: Some(200),
                    ..Default::default()
                },
            );
        }
        let limited = harness
            .call("GET", route, &[("registry-client", "page")])
            .await;
        assert_problem(
            &limited,
            StatusCode::TOO_MANY_REQUESTS,
            "session.rate-limited",
        );
        assert_eq!(limited.header("registry-call-id"), None);
        assert_eq!(
            harness.call("GET", "/check/find/page", &[]).await.status,
            StatusCode::TOO_MANY_REQUESTS,
        );
        let sign_in_rate = harness.config.rate_limits.global_sign_in;
        let app = crate::public::App {
            config: harness.config.clone(),
            store: harness.store.clone(),
            grants: harness.issuer.clone(),
            journal: lines.journal(&harness.config),
            global_sign_in: Arc::new(
                TokenBucketLimiter::new(TokenBucketConfig {
                    requests_per_minute: sign_in_rate.requests_per_minute.get(),
                    burst: sign_in_rate.burst.get(),
                })
                .expect("validated sign-in limit"),
            ),
            per_person: super::public_limiter(&harness.config),
        };
        assert!(app.admit_sign_in().await.is_ok());
        assert!(app.admit_sign_in().await.is_ok());
        assert!(app.admit_sign_in().await.is_ok());
        assert!(app.admit_sign_in().await.is_err());
        assert!(lines.text().is_empty());
        harness
            .checker
            .live_calls()
            .end_all(Duration::from_secs(2))
            .await;
        let entries: Vec<Value> = lines
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("audit entry"))
            .collect();
        assert_eq!(entries.len(), 2);
        let mut totals = std::collections::BTreeMap::new();
        for entry in &entries {
            let record = entry["record"].as_object().expect("public count record");
            let keys: std::collections::BTreeSet<_> = record.keys().map(String::as_str).collect();
            assert_eq!(
                keys,
                [
                    "windowStart",
                    "windowEnd",
                    "function",
                    "declarationDigest",
                    "outcome",
                    "count"
                ]
                .into_iter()
                .collect()
            );
            assert_eq!(record["function"], "renew");
            assert_eq!(
                record["declarationDigest"],
                harness.config.declaration_digest().unwrap()
            );
            assert_eq!(
                record["windowEnd"].as_i64().unwrap() - record["windowStart"].as_i64().unwrap(),
                60
            );
            totals.insert(
                record["outcome"].as_str().unwrap(),
                record["count"].as_u64().unwrap(),
            );
        }
        assert_eq!(totals, [("refused-at-admission", 1), ("served", 2)].into());
    }

    #[tokio::test]
    async fn exhausting_global_sign_in_does_not_throttle_public_routes() {
        let lines = AuditLines::default();
        let runtime = crate::config::functions_tests::with_public_function()
            .replace("pages:\n", "pages:\n  - prefix: /find/\n    public: true\n")
            .replace(
                "\nsignIns:\n",
                "\nrateLimits:\n  globalSignIn: {requestsPerMinute: 1, burst: 1}\nsignIns:\n",
            );
        let harness = Harness::with_functions(&runtime, &lines);
        let sign_in_rate = harness.config.rate_limits.global_sign_in;
        let app = crate::public::App {
            config: harness.config.clone(),
            store: harness.store.clone(),
            grants: harness.issuer.clone(),
            journal: lines.journal(&harness.config),
            global_sign_in: Arc::new(
                TokenBucketLimiter::new(TokenBucketConfig {
                    requests_per_minute: sign_in_rate.requests_per_minute.get(),
                    burst: sign_in_rate.burst.get(),
                })
                .expect("validated sign-in limit"),
            ),
            per_person: super::public_limiter(&harness.config),
        };
        assert!(app.admit_sign_in().await.is_ok());
        assert!(app.admit_sign_in().await.is_err());

        // Public pages and public functions use globalPublic (default 900/300),
        // so exhausting globalSignIn leaves both admitted.
        assert_eq!(
            harness.call("GET", "/check/find/page", &[]).await.status,
            StatusCode::OK,
        );
        for _ in 0..2 {
            let reply = harness
                .call(
                    "GET",
                    "/check/api/functions/renew",
                    &[("registry-client", "page")],
                )
                .await;
            assert_eq!(reply.status, StatusCode::OK);
            harness.checker.passes().release_with(
                pass_of(&reply),
                crate::pass::Release {
                    status: Some(200),
                    ..Default::default()
                },
            );
        }
    }

    /// A flood of anonymous or malformed function calls adds nothing to the
    /// audit journal, so it cannot fill the audit disk: only a known
    /// caller's call is journaled.
    #[tokio::test]
    async fn refused_anonymous_function_calls_write_no_journal_entry() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let unknown = harness.cookie_header(&random_token().expect("random"));
        let page = [
            ("registry-client", "page"),
            ("origin", "https://app.example"),
            ("sec-fetch-site", "same-origin"),
        ];
        let with_cookie = [
            ("cookie", unknown.as_str()),
            ("registry-client", "page"),
            ("origin", "https://app.example"),
        ];
        let cases: [(&str, &[(&str, &str)]); 5] = [
            // No session at all.
            ("/check/api/functions/renew", &page),
            // A session the service does not hold.
            ("/check/api/functions/renew", &with_cookie),
            // The entry rule fails: no page header, or another origin.
            (
                "/check/api/functions/renew",
                &[("cookie", unknown.as_str())],
            ),
            (
                "/check/api/functions/renew",
                &[
                    ("cookie", unknown.as_str()),
                    ("registry-client", "page"),
                    ("origin", "https://evil.example"),
                ],
            ),
            // No such function.
            ("/check/api/functions/missing", &page),
        ];
        for _ in 0..20 {
            for (target, headers) in cases {
                let reply = harness.call("POST", target, headers).await;
                assert_ne!(reply.status, StatusCode::OK, "{target}");
                assert!(reply.header("registry-call-pass").is_none(), "{target}");
            }
        }
        assert_eq!(lines.text(), "");
        // A known caller's call is journaled, so the capture above sees what
        // the journal writes.
        let cookie = harness.sign_in("citizen");
        assert_eq!(
            harness.function(&cookie, "POST").await.status,
            StatusCode::OK
        );
        assert!(lines.text().contains("\"action\":\"function-admit\""));
    }

    /// A known caller refused at admission is journaled once, with the
    /// problem code's suffix as the reason, before the answer leaves.
    #[tokio::test]
    async fn a_refused_admission_of_a_known_caller_is_journaled_once() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        // A kind the function does not admit.
        let staff = harness.sign_in("staff");
        let reply = harness.function(&staff, "POST").await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
        let call_id = reply
            .header("registry-call-id")
            .expect("call id")
            .to_owned();
        let refused = lines.responses("function-admit");
        assert_eq!(refused.len(), 1, "{refused:?}");
        let record = &refused[0];
        assert_eq!(record["outcome"], "refused");
        assert_eq!(record["reason"], "refused");
        assert_eq!(record["callId"], call_id.as_str());
        assert_eq!(record["function"], "renew");
        assert_eq!(record["door"], "cookie");
        assert_eq!(record["declarationDigest"], "d".repeat(64));
        assert_eq!(record["via"], "page");
        assert_eq!(record["callerKind"], "person");
        assert_eq!(record["signIn"], "staff");
        assert!(record["principalPseudonym"].is_string());
        assert!(record["clientPseudonym"].is_string());

        // A session at its bound of live passes is busy.
        let citizen = harness.sign_in("citizen");
        for _ in 0..16 {
            assert_eq!(
                harness.function(&citizen, "POST").await.status,
                StatusCode::OK
            );
        }
        let reply = harness.function(&citizen, "POST").await;
        assert_problem(&reply, StatusCode::SERVICE_UNAVAILABLE, "session.busy");
        let busy: Vec<Value> = lines
            .responses("function-admit")
            .into_iter()
            .filter(|record| record["outcome"] == "busy")
            .collect();
        assert_eq!(busy.len(), 1, "{busy:?}");
        assert_eq!(busy[0]["reason"], "busy");
        assert_eq!(busy[0]["signIn"], "citizen");
        assert_eq!(
            busy[0]["callId"],
            reply.header("registry-call-id").expect("call id")
        );
        assert_eq!(lines.responses("function-admit").len(), 18);
    }

    /// A refusal the journal cannot record is unavailable, as an admission
    /// is.
    #[tokio::test]
    async fn a_refused_admission_the_journal_cannot_record_is_unavailable() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let staff = harness.sign_in("staff");
        let citizen = harness.sign_in("citizen");
        for _ in 0..16 {
            harness.function(&citizen, "POST").await;
        }
        lines.fail();
        for cookie in [&staff, &citizen] {
            let reply = harness.function(cookie, "POST").await;
            assert_problem(
                &reply,
                StatusCode::SERVICE_UNAVAILABLE,
                "session.unavailable",
            );
        }
    }

    #[tokio::test]
    async fn page_caller_header_matches_the_golden_fixture() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/caller-headers.json")).unwrap();
        let person = &fixture["person"];
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let claims = serde_json::json!({"name": "Fixture Person"});
        let cookie = harness.sign_in_for(
            "citizen",
            true,
            None,
            Some((
                "fixture-person".to_owned(),
                claims.as_object().unwrap().clone(),
            )),
        );
        let reply = harness.function(&cookie, "POST").await;
        assert_eq!(reply.status, StatusCode::OK);
        let header = reply.header("registry-call-caller").expect("caller header");
        assert_eq!(Some(header), person["header"].as_str());
        let decoded: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
        assert_eq!(decoded, person["decoded"]);
    }

    #[tokio::test]
    async fn a_page_call_to_a_function_gets_a_pass_and_never_a_token() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let cookie = harness.sign_in("citizen");
        let reply = harness.function(&cookie, "POST").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.authorization(), None);
        assert_eq!(
            reply.header("x-envoy-auth-headers-to-remove"),
            Some("authorization")
        );
        let pass = pass_of(&reply);
        assert!(crate::pass::well_formed_pass(pass));
        let call_id = reply.header("registry-call-id").expect("call id");
        assert_eq!(call_id.len(), 32);
        assert!(call_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
        // The call id is the trace id; the span id is the check's own.
        let trace = reply.header("traceparent").expect("traceparent");
        let parts: Vec<&str> = trace.split('-').collect();
        assert_eq!(parts.len(), 4, "{trace}");
        assert_eq!((parts[0], parts[1], parts[3]), ("00", call_id, "01"));
        assert_eq!(parts[2].len(), 16);
        assert!(parts[2]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
        let caller: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(reply.header("registry-call-caller").expect("caller"))
                .expect("base64url"),
        )
        .expect("json");
        assert_eq!(
            caller,
            serde_json::json!({
                "kind": "person",
                "via": "page",
                "person": {
                    "subject": format!("subject-{cookie}"),
                    "issuer": "https://id.example",
                    "signInKind": "citizen",
                    "claims": harness.store.claims(&SessionKey::of_cookie(&cookie)).expect("claims"),
                },
            })
        );
        // The time the call has left, in milliseconds: the function's own
        // timeout at the moment of the call.
        assert_eq!(reply.header("registry-call-timeout"), Some("10000"));
        // Only the pass and the call's facts: no header carries a token.
        for (name, value) in &reply.headers {
            assert!(
                name.as_str().starts_with("registry-call-")
                    || name == "traceparent"
                    || name == "x-envoy-auth-headers-to-remove"
                    || name == header::CONTENT_LENGTH,
                "{name}"
            );
            assert!(!value.to_str().expect("ascii").contains("access-"));
        }
        let grant = harness.checker.passes().find(pass).expect("live");
        assert_eq!(grant.function, "renew");
        assert_eq!(grant.call_id, call_id);
        assert_eq!(
            grant.as_caller,
            [
                PassProduct {
                    product: "permits".to_owned(),
                    module: "breg".to_owned()
                },
                PassProduct {
                    product: "documents".to_owned(),
                    module: "documents".to_owned()
                }
            ]
        );
        assert_eq!(
            grant.holder,
            PassHolder::Person {
                session: SessionKey::of_cookie(&cookie),
                kind: "citizen".to_owned(),
                principal: harness
                    .checker
                    .inner
                    .journal
                    .as_ref()
                    .expect("journal")
                    .person_at("https://id.example", &format!("subject-{cookie}"))
                    .expect("pseudonym"),
            }
        );
        let audit = lines.text();
        assert!(audit.contains("\"action\":\"function-admit\""), "{audit}");
        assert_eq!(
            lines.responses("function-admit")[0]["declarationDigest"],
            "d".repeat(64)
        );
        assert!(audit.contains(call_id));
        assert!(!audit.contains(pass));
        assert!(!audit.contains(&cookie));
        assert!(!audit.contains("subject-"));
        assert!(!audit.contains("/api/functions"));
    }

    #[tokio::test]
    async fn a_pass_reaches_only_the_declared_products_whose_module_admits_the_kind() {
        let lines = AuditLines::default();
        let text = functions()
            .replace(
                "    prefix: /api/documents/\n    audience: person\n",
                "    prefix: /api/documents/\n    audience: person\n    signIns: [staff]\n",
            )
            .replace(
                "signIns: [citizen]\npages",
                "signIns: [citizen, staff]\npages",
            );
        let harness = Harness::with_functions(&text, &lines);
        let cookie = harness.sign_in("citizen");
        let reply = harness.function(&cookie, "GET").await;
        let grant = harness
            .checker
            .passes()
            .find(pass_of(&reply))
            .expect("live");
        assert_eq!(grant.module_of("permits"), Some("breg"));
        assert_eq!(grant.module_of("documents"), None);
        assert_eq!(grant.as_caller.len(), 1);
    }

    #[tokio::test]
    async fn the_entry_rule_holds_for_every_method() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let cookie = harness.sign_in("citizen");
        let session = harness.cookie_header(&cookie);
        let origin = "https://app.example";
        let refused: [&[(&str, &str)]; 9] = [
            &[],
            &[("registry-client", "Page")],
            &[("registry-client", "page"), ("registry-client", "page")],
            &[
                ("registry-client", "page"),
                ("origin", "https://evil.example"),
            ],
            &[("registry-client", "page"), ("origin", "null")],
            &[
                ("registry-client", "page"),
                ("origin", origin),
                ("origin", origin),
            ],
            &[
                ("registry-client", "page"),
                ("sec-fetch-site", "cross-site"),
            ],
            &[("registry-client", "page"), ("sec-fetch-site", "same-site")],
            &[("registry-client", "page"), ("sec-fetch-site", "none")],
        ];
        let allowed: [&[(&str, &str)]; 4] = [
            &[("registry-client", "page")],
            &[("registry-client", "page"), ("origin", origin)],
            &[
                ("registry-client", "page"),
                ("sec-fetch-site", "same-origin"),
            ],
            &[
                ("registry-client", "page"),
                ("origin", origin),
                ("sec-fetch-site", "same-origin"),
            ],
        ];
        for method in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            for extra in refused {
                let mut headers = vec![("cookie", session.as_str())];
                headers.extend_from_slice(extra);
                let reply = harness
                    .call(method, "/check/api/functions/renew/step", &headers)
                    .await;
                if method == "HEAD" {
                    assert_eq!(reply.status, StatusCode::FORBIDDEN);
                } else {
                    assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
                }
                assert_eq!(
                    reply.header("registry-call-pass"),
                    None,
                    "{method} {extra:?}"
                );
            }
            for extra in allowed {
                // A fresh session each time: one holds at most 16 passes.
                let session = harness.cookie_header(&harness.sign_in("citizen"));
                let mut headers = vec![("cookie", session.as_str())];
                headers.extend_from_slice(extra);
                let reply = harness
                    .call(method, "/check/api/functions/renew/step", &headers)
                    .await;
                assert_eq!(reply.status, StatusCode::OK, "{method} {extra:?}");
                assert!(reply.header("registry-call-pass").is_some());
            }
        }
    }

    #[tokio::test]
    async fn a_function_call_needs_a_live_session_of_a_caller_kind() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let reply = harness
            .function(&random_token().expect("random"), "POST")
            .await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        let staff = harness.sign_in("staff");
        let reply = harness.function(&staff, "POST").await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
        assert_eq!(harness.checker.passes().live(), 0);
        let reply = harness
            .call(
                "GET",
                "/check/api/functions/renewal",
                &[("registry-client", "page")],
            )
            .await;
        assert_problem(&reply, StatusCode::NOT_FOUND, "session.not-found");
    }

    /// A path under the functions' prefix that no declared function holds is
    /// a 404 `session.not-found`, whoever asks and however: it is no function
    /// call, so it gets no call id, no pass and no journal entry, and only
    /// the one operational log line.
    #[tokio::test]
    async fn a_path_no_function_holds_is_not_found_and_is_no_call() {
        captured_logs();
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let citizen = harness.sign_in("citizen");
        let session = harness.cookie_header(&citizen);
        let page = [
            ("cookie", session.as_str()),
            ("registry-client", "page"),
            ("origin", "https://app.example"),
            ("sec-fetch-site", "same-origin"),
        ];
        let cross = [
            ("cookie", session.as_str()),
            ("sec-fetch-site", "cross-site"),
        ];
        type Headers<'a> = &'a [(&'a str, &'a str)];
        let cases: [(&str, &str, Headers<'_>); 7] = [
            ("POST", "/check/api/functions/missing", &page),
            ("GET", "/check/api/functions/missing/step?x=1", &page),
            ("POST", "/check/api/functions/renewal", &page),
            ("DELETE", "/check/api/functions/missing", &[]),
            ("GET", "/check/api/functions/missing", &[]),
            ("POST", "/check/api/functions/missing", &cross),
            ("GET", "/check/api/functions/", &page),
        ];
        for (method, target, headers) in cases {
            let reply = harness.call(method, target, headers).await;
            assert_problem(&reply, StatusCode::NOT_FOUND, "session.not-found");
            assert_eq!(reply.header("registry-call-id"), None, "{method} {target}");
            assert_eq!(reply.header("registry-call-pass"), None, "{target}");
            assert_eq!(reply.header("retry-after"), None, "{target}");
        }
        assert_eq!(harness.checker.passes().live(), 0);
        assert_eq!(lines.text(), "");
        assert!(captured_logs().contains("not-found"));
        // A declared function's own paths are still its own.
        let reply = harness.function(&citizen, "POST").await;
        assert_eq!(reply.status, StatusCode::OK);
        // A path that fails the path rules is refused before any lookup.
        let reply = harness
            .call("GET", "/check/api/functions/missing/../renew", &page)
            .await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
    }

    /// Without a declared function, the functions' prefix is no different
    /// from any other path: one no module or page holds is refused.
    #[tokio::test]
    async fn without_functions_a_path_under_their_prefix_is_refused() {
        let harness = Harness::new();
        let reply = harness
            .call("GET", "/check/api/functions/missing", &[])
            .await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
    }

    #[tokio::test]
    async fn a_function_call_the_journal_cannot_record_gets_no_pass() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let cookie = harness.sign_in("citizen");
        lines.fail();
        let reply = harness.function(&cookie, "POST").await;
        assert_problem(
            &reply,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
        );
        assert_eq!(reply.header("registry-call-pass"), None);
        assert_eq!(harness.checker.passes().live(), 0);
    }

    #[test]
    fn a_call_id_needs_at_least_one_nonzero_byte() {
        assert_eq!(super::call_id_from_bytes([0; 16]), None);
        assert_eq!(
            super::call_id_from_bytes([0x3a; 16]).as_deref(),
            Some("3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a")
        );
    }

    /// Every answer to a function call carries a call id a page can report:
    /// the pass's on an allow, a fresh one on each refusal. Each refusal is
    /// the service's own marked problem.
    #[tokio::test]
    async fn every_answer_to_a_function_call_carries_a_call_id() {
        fn call_id(reply: &Reply) -> String {
            let id = reply.header("registry-call-id").expect("a call id");
            assert_eq!(id.len(), 32, "{id}");
            assert!(id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
            assert!(id.bytes().any(|byte| byte != b'0'));
            id.to_owned()
        }
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let mut seen = std::collections::BTreeSet::new();

        let reply = harness
            .function(&random_token().expect("random"), "POST")
            .await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        seen.insert(call_id(&reply));

        let staff = harness.sign_in("staff");
        let reply = harness.function(&staff, "POST").await;
        assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
        seen.insert(call_id(&reply));

        let citizen = harness.sign_in("citizen");
        let session = harness.cookie_header(&citizen);
        for extra in [
            ("origin", "https://evil.example"),
            ("sec-fetch-site", "cross-site"),
        ] {
            let reply = harness
                .call(
                    "POST",
                    "/check/api/functions/renew",
                    &[
                        ("cookie", session.as_str()),
                        ("registry-client", "page"),
                        extra,
                    ],
                )
                .await;
            assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
            seen.insert(call_id(&reply));
        }

        for _ in 0..16 {
            let reply = harness.function(&citizen, "POST").await;
            assert_eq!(reply.status, StatusCode::OK);
            let id = call_id(&reply);
            let grant = harness
                .checker
                .passes()
                .find(pass_of(&reply))
                .expect("live");
            assert_eq!(grant.call_id, id);
            seen.insert(id);
        }
        let reply = harness.function(&citizen, "POST").await;
        assert_problem(&reply, StatusCode::SERVICE_UNAVAILABLE, "session.busy");
        seen.insert(call_id(&reply));

        let other = harness.sign_in("citizen");
        lines.fail();
        let reply = harness.function(&other, "POST").await;
        assert_problem(
            &reply,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
        );
        seen.insert(call_id(&reply));
        assert_eq!(seen.len(), 22, "every call has its own id");

        // A module call is no function call: its answers carry none.
        let reply = harness
            .call("GET", "/check/api/registry/records", &[])
            .await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert_eq!(reply.header("registry-call-id"), None);
    }

    /// A function call the journal cannot record is refused; once the audit
    /// destination heals, the next call is recorded and gets its pass, with
    /// no restart. A reopen is tried at most once a second.
    #[tokio::test]
    async fn a_function_call_is_admitted_again_once_the_journal_recovers() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions_reopening(&functions(), &lines);
        let cookie = harness.sign_in("citizen");
        lines.fail();
        for _ in 0..2 {
            let reply = harness.function(&cookie, "POST").await;
            assert_problem(
                &reply,
                StatusCode::SERVICE_UNAVAILABLE,
                "session.unavailable",
            );
        }
        lines.heal();
        let reply = harness.function(&cookie, "POST").await;
        assert_problem(
            &reply,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
        );
        assert_eq!(harness.checker.passes().live(), 0);

        harness.clock.advance(Duration::from_secs(1));
        let reply = harness.function(&cookie, "POST").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.header("registry-call-pass").is_some());
        assert_eq!(
            lines
                .text()
                .matches("\"action\":\"function-admit\"")
                .count(),
            2,
            "one request and one response"
        );
    }

    #[tokio::test]
    async fn a_function_call_without_a_journal_gets_no_pass() {
        let harness = Harness::with_document(&functions());
        let cookie = harness.sign_in("citizen");
        let reply = harness.function(&cookie, "POST").await;
        assert_problem(
            &reply,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
        );
        assert_eq!(harness.checker.passes().live(), 0);
    }

    #[tokio::test]
    async fn the_seventeenth_live_pass_of_a_session_is_busy() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let cookie = harness.sign_in("citizen");
        for _ in 0..16 {
            assert_eq!(
                harness.function(&cookie, "POST").await.status,
                StatusCode::OK
            );
        }
        let reply = harness.function(&cookie, "POST").await;
        assert_problem(&reply, StatusCode::SERVICE_UNAVAILABLE, "session.busy");
        let other = harness.sign_in("citizen");
        assert_eq!(
            harness.function(&other, "POST").await.status,
            StatusCode::OK
        );
        harness.clock.advance(Duration::from_secs(10));
        assert_eq!(
            harness.function(&cookie, "POST").await.status,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn no_log_line_carries_a_pass_or_the_caller() {
        captured_logs();
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let cookie = harness.sign_in("citizen");
        let reply = harness.function(&cookie, "POST").await;
        let pass = pass_of(&reply).to_owned();
        let person = reply
            .header("registry-call-caller")
            .expect("caller")
            .to_owned();
        lines.fail();
        harness.function(&cookie, "POST").await;
        let text = captured_logs();
        assert!(text.contains("session check"));
        for secret in [
            pass.as_str(),
            &pass[pass.len() - 43..],
            person.as_str(),
            &cookie,
            "subject-",
        ] {
            assert!(!text.contains(secret), "a log line carries a secret value");
        }
    }

    #[tokio::test]
    async fn no_log_line_carries_a_cookie_a_token_or_a_path() {
        captured_logs();
        let harness = Harness::new();
        let cookie = harness.sign_in("staff");
        let person = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
            .expect("refresh");
        let access = harness.bearer(&cookie, PERSON);
        let session = harness.cookie_header(&cookie);
        harness.get(&cookie, "/check/api/registry/records").await;
        harness.get(&cookie, "/check/apply/path-canary").await;
        harness.get(&cookie, "/check/api/nowhere/path-canary").await;
        harness
            .call(
                "POST",
                "/check/api/registry/records",
                &[("cookie", &session)],
            )
            .await;
        // An unreachable issuer, then a refused renewal.
        harness.issuer.set_unavailable(true);
        harness.clock.advance(Duration::from_secs(250));
        harness.get(&cookie, "/check/api/registry/records").await;
        harness.issuer.set_unavailable(false);
        harness.clock.advance(Duration::from_secs(60));
        harness
            .issuer
            .revoke("staff", &person)
            .await
            .expect("revoked");
        harness.get(&cookie, "/check/api/registry/records").await;
        let text = captured_logs();
        assert!(text.contains("session check"), "the check logs its outcome");
        for secret in [
            cookie.as_str(),
            person.expose(),
            "refresh-",
            "access-",
            "canary",
            access.to_str().expect("ascii"),
        ] {
            assert!(!text.contains(secret), "a log line carries a secret value");
        }
    }

    #[tokio::test]
    async fn a_session_ended_during_a_renewal_has_its_rotated_token_revoked() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let original = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
            .expect("refresh");
        harness.clock.advance(Duration::from_secs(250));
        harness.issuer.close_gate();
        let request = Request::builder()
            .uri("/check/api/registry/records")
            .header("cookie", harness.cookie_header(&cookie))
            .body(Body::empty())
            .expect("request");
        let router = harness.router.clone();
        let call = tokio::spawn(async move { router.oneshot(request).await.expect("response") });
        harness.issuer.refresh_started().await;
        assert!(harness
            .store
            .remove(&SessionKey::of_cookie(&cookie))
            .is_some());
        harness.issuer.open_gate();
        let reply = reply(call.await.expect("task")).await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert_eq!(harness.issuer.refresh_calls(), 1);
        until_revoked(&harness, 1).await;
        assert_eq!(harness.issuer.revoke_calls(), 1);
        assert!(harness.issuer.family_revoked(&original));
    }

    #[tokio::test]
    async fn a_session_removed_between_the_two_store_reads_is_expired_not_forbidden() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let checker = Checker::new(
            harness.config.clone(),
            harness.store.clone(),
            harness.issuer.clone(),
        );
        let live = harness
            .store
            .live(&SessionKey::of_cookie(&cookie))
            .expect("live");
        harness.store.remove(&SessionKey::of_cookie(&cookie));
        let module = &harness.config.modules[0];
        let decision = checker
            .module_call(
                module,
                &SessionKey::of_cookie(&cookie),
                &live,
                Instant::now() + Duration::from_secs(3),
            )
            .await;
        assert!(matches!(decision, Decision::Expired), "{decision:?}");
    }

    #[tokio::test]
    async fn renewal_keeps_working_across_rotations() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let mut seen = vec![harness.bearer(&cookie, PERSON)];
        for round in 1..=4 {
            harness.clock.advance(Duration::from_secs(250));
            let reply = harness.get(&cookie, "/check/api/registry/records").await;
            assert_allowed(&reply);
            let token = reply.authorization().expect("token");
            assert!(!seen.contains(&token), "round {round} reuses a token");
            seen.push(token);
            assert_eq!(harness.issuer.refresh_calls(), round);
        }
        let refresh = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
            .expect("refresh");
        assert!(!harness.issuer.family_revoked(&refresh));
    }

    #[tokio::test]
    async fn a_check_dropped_during_a_refresh_still_stores_the_rotated_token() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let old = harness.bearer(&cookie, PERSON);
        let first_refresh = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
            .expect("refresh");
        harness.clock.advance(Duration::from_secs(250));
        harness.issuer.close_gate();
        let router = harness.router.clone();
        let request = Request::builder()
            .uri("/check/api/registry/records")
            .header("cookie", harness.cookie_header(&cookie))
            .body(Body::empty())
            .expect("request");
        let task = tokio::spawn(async move { router.oneshot(request).await });
        harness.issuer.refresh_started().await;
        // The gateway gives up: the handler is dropped mid-renewal.
        task.abort();
        assert!(task.await.expect_err("aborted").is_cancelled());
        harness.issuer.open_gate();
        tokio::time::timeout(Duration::from_secs(5), async {
            while harness.bearer(&cookie, PERSON) == old {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the renewal finished and was stored");
        let rotated = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
            .expect("refresh");
        assert_ne!(rotated.expose(), first_refresh.expose());
        // The next renewal presents the rotated token, not the used one.
        harness.clock.advance(Duration::from_secs(250));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_allowed(&reply);
        assert_eq!(harness.issuer.refresh_calls(), 2);
        assert!(!harness.issuer.family_revoked(&rotated));
    }

    #[tokio::test]
    async fn invalid_grant_ends_the_session() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let refresh = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
            .expect("refresh");
        harness
            .issuer
            .revoke("citizen", &refresh)
            .await
            .expect("revoked");
        harness.clock.advance(Duration::from_secs(250));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert!(harness
            .store
            .live(&SessionKey::of_cookie(&cookie))
            .is_none());
        let page = harness.get(&cookie, "/check/apply/form").await;
        assert_eq!(page.status, StatusCode::FOUND);
    }

    #[tokio::test]
    async fn a_reused_refresh_token_ends_the_session() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let refresh = harness
            .store
            .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
            .expect("refresh");
        // Someone else spends the token first.
        harness
            .issuer
            .refresh("citizen", &refresh, PERSON)
            .await
            .expect("spent elsewhere");
        harness.clock.advance(Duration::from_secs(250));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert!(harness
            .store
            .live(&SessionKey::of_cookie(&cookie))
            .is_none());
    }

    #[tokio::test]
    async fn a_transport_failure_allows_an_unexpired_token_and_refuses_an_expired_one() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        harness.issuer.set_unavailable(true);
        harness.clock.advance(Duration::from_secs(250));
        let old = harness.bearer(&cookie, PERSON);
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_allowed(&reply);
        assert_eq!(reply.authorization(), Some(old));
        assert_eq!(harness.issuer.refresh_calls(), 1);
        harness.clock.advance(Duration::from_secs(60));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(
            &reply,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
        );
        assert!(
            harness
                .store
                .live(&SessionKey::of_cookie(&cookie))
                .is_some(),
            "the session is kept"
        );
        // The refresh token was never spent, so the issuer coming back recovers
        // once the backoff has passed.
        harness.issuer.set_unavailable(false);
        harness.clock.advance(Duration::from_secs(10));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_allowed(&reply);
        assert_eq!(reply.authorization(), Some(harness.bearer(&cookie, PERSON)));
    }

    #[tokio::test]
    async fn a_session_without_a_refresh_token_lasts_as_long_as_its_token() {
        let harness = Harness::new();
        let cookie = harness.sign_in_with("citizen", false);
        let old = harness.bearer(&cookie, PERSON);
        harness.clock.advance(Duration::from_secs(250));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_allowed(&reply);
        assert_eq!(reply.authorization(), Some(old));
        harness.clock.advance(Duration::from_secs(60));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert!(harness
            .store
            .live(&SessionKey::of_cookie(&cookie))
            .is_none());
        assert_eq!(harness.issuer.refresh_calls(), 0);
    }

    // Step 7 and the listener.

    #[tokio::test]
    async fn every_allow_removes_the_cookie_and_every_denial_is_no_store() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        assert_allowed(&harness.get(&cookie, "/check/apply/").await);
        assert_allowed(&harness.get(&cookie, "/check/api/registry/x").await);
        for (target, status, code) in [
            (
                "/check/api/casework/x",
                StatusCode::FORBIDDEN,
                "session.refused",
            ),
            ("/check/nowhere/", StatusCode::FORBIDDEN, "session.refused"),
        ] {
            assert_problem(&harness.get(&cookie, target).await, status, code);
        }
    }

    #[tokio::test]
    async fn a_denial_carries_no_value_from_the_request() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let reply = harness
            .get(&cookie, "/check/api/casework/secret-path-canary")
            .await;
        let text = String::from_utf8(reply.body.clone()).expect("utf8");
        assert!(!text.contains("canary"), "{text}");
        assert!(!text.contains(&cookie), "{text}");
    }

    #[tokio::test]
    async fn health_routes_answer_without_a_session() {
        let harness = Harness::new();
        for target in ["/healthz", "/readyz"] {
            let reply = harness.call("GET", target, &[]).await;
            assert_eq!(reply.status, StatusCode::OK);
        }
    }

    /// The renewal the check runs is shared: another caller holding a live
    /// session renews a due token through it, under the same permits.
    #[tokio::test]
    async fn the_shared_renewal_renews_a_due_token_for_another_caller() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let old = harness.bearer(&cookie, PERSON);
        let live = harness
            .store
            .live(&SessionKey::of_cookie(&cookie))
            .expect("live");
        let read = |harness: &Harness| match harness
            .store
            .checked_access(&SessionKey::of_cookie(&cookie), [PERSON])
        {
            CheckedAccess::Present {
                now,
                grants: [access],
            } => (now, access),
            _ => panic!("the session holds the audience"),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let (now, access) = read(&harness);
        let fresh = harness
            .checker
            .freshen(
                &SessionKey::of_cookie(&cookie),
                &live,
                PERSON,
                &access,
                now,
                deadline,
            )
            .await;
        assert!(matches!(fresh, Freshness::Current));
        assert_eq!(harness.issuer.refresh_calls(), 0);

        harness.clock.advance(Duration::from_secs(250));
        let (now, access) = read(&harness);
        let fresh = harness
            .checker
            .freshen(
                &SessionKey::of_cookie(&cookie),
                &live,
                PERSON,
                &access,
                now,
                deadline,
            )
            .await;
        assert!(matches!(fresh, Freshness::Reread));
        assert_eq!(harness.issuer.refresh_calls(), 1);
        assert_ne!(harness.bearer(&cookie, PERSON), old);

        // With no permit free, a due token is not renewed: the caller reads
        // the session again and finds the token it had.
        let limited = Harness::with_refresh_limit(0);
        let cookie = limited.sign_in("citizen");
        let live = limited
            .store
            .live(&SessionKey::of_cookie(&cookie))
            .expect("live");
        limited.clock.advance(Duration::from_secs(250));
        let (now, access) = match limited
            .store
            .checked_access(&SessionKey::of_cookie(&cookie), [PERSON])
        {
            CheckedAccess::Present {
                now,
                grants: [access],
            } => (now, access),
            _ => panic!("the session holds the audience"),
        };
        let fresh = limited
            .checker
            .freshen(
                &SessionKey::of_cookie(&cookie),
                &live,
                PERSON,
                &access,
                now,
                deadline,
            )
            .await;
        assert!(matches!(fresh, Freshness::Reread));
        assert_eq!(limited.issuer.refresh_calls(), 0);
    }

    /// A marked busy refusal of a function call, as the check gives it.
    fn busy_call() -> Response {
        Decision::CallRefused {
            call_id: "0123456789abcdef0123456789abcdef".to_owned(),
            answer: Box::new(Decision::Busy),
        }
        .into_response()
    }

    #[tokio::test]
    async fn a_server_error_goes_out_as_the_carrier_with_its_status() {
        let before = reply(busy_call()).await;
        assert_eq!(before.status, StatusCode::SERVICE_UNAVAILABLE);
        let carried = reply(carry_server_error(busy_call()).await).await;
        assert_eq!(carried.status.as_u16(), CARRIER_STATUS);
        assert_eq!(carried.status, StatusCode::FAILED_DEPENDENCY);
        let mut expected = before.headers.clone();
        expected.insert(SESSION_STATUS_HEADER, HeaderValue::from_static("503"));
        assert_eq!(carried.headers, expected);
        assert_eq!(carried.header("retry-after"), Some("1"));
        assert_eq!(carried.header(ANSWER_MARKER_HEADER), Some("1"));
        assert_eq!(
            carried.header(CALL_ID_HEADER),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(carried.body, before.body);
        assert_eq!(carried.code(), "session.busy");
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            let carried =
                reply(carry_server_error(problem(ProblemKind::Unavailable, status)).await).await;
            assert_eq!(carried.status.as_u16(), CARRIER_STATUS, "{status}");
            assert_eq!(
                carried.header(SESSION_STATUS_HEADER),
                Some(status.as_str()),
                "{status}"
            );
        }

        // Every other answer passes unchanged.
        let others = || {
            [
                Decision::allow(None),
                Decision::SignIn("/session/sign-in?return=%2Fapply%2F".to_owned()),
                Decision::Refused,
                Decision::Expired,
                Decision::CallEnded,
                Decision::NotFound,
                Decision::DeclarationMismatch,
                Decision::CallRefused {
                    call_id: "0123456789abcdef0123456789abcdef".to_owned(),
                    answer: Box::new(Decision::Expired),
                },
            ]
        };
        for (decision, again) in others().into_iter().zip(others()) {
            let before = reply(decision.into_response()).await;
            let after = reply(carry_server_error(again.into_response()).await).await;
            assert_eq!(after.status, before.status);
            assert_eq!(after.headers, before.headers, "{:?}", before.status);
            assert_eq!(after.body, before.body, "{:?}", before.status);
            assert_eq!(after.header(SESSION_STATUS_HEADER), None);
        }
    }

    /// The carrier status means a carried 5xx and nothing else: no answer
    /// either router gives has it before the carrier runs.
    #[tokio::test]
    async fn neither_router_answers_the_carrier_status_for_another_reason() {
        for kind in ProblemKind::ALL {
            assert!(!kind.http_statuses().contains(&CARRIER_STATUS), "{kind:?}");
        }
        let harness = Harness::new();
        let pass = harness
            .checker
            .passes()
            .mint(PassGrant {
                holder: PassHolder::Person {
                    session: SessionKey::of_cookie("a"),
                    kind: "citizen".to_owned(),
                    principal: "person-pseudonym".to_owned(),
                },
                function: "renew".to_owned(),
                as_caller: vec![],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
            })
            .expect("minted");
        let decisions = [
            Decision::allow(None),
            Decision::allow(Some(BearerToken::new("token-value").expect("token"))),
            Decision::SignIn("/session/sign-in".to_owned()),
            Decision::Refused,
            Decision::Expired,
            Decision::MachineRefused,
            Decision::MissingMachineKey,
            Decision::CoordinatorRunHeaders,
            Decision::CoordinatorTimeout,
            Decision::RateLimited { retry_after: 1 },
            Decision::Unavailable,
            Decision::Call(Box::new(CallHeaders {
                pass,
                call_id: "0123456789abcdef0123456789abcdef".to_owned(),
                caller: "e30".to_owned(),
                timeout_milliseconds: 10,
                traceparent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01".to_owned(),
                machine: None,
                public: false,
            })),
            Decision::Busy,
            Decision::CallEnded,
            Decision::Restarted,
            Decision::DeclarationMismatch,
            Decision::NotFound,
            Decision::CallRefused {
                call_id: "0123456789abcdef0123456789abcdef".to_owned(),
                answer: Box::new(Decision::Busy),
            },
        ];
        for decision in decisions {
            // A variant added to `Decision` fails to compile here until this
            // test lists it.
            match &decision {
                Decision::Allow { .. }
                | Decision::SignIn(_)
                | Decision::Refused
                | Decision::MachineRefused
                | Decision::MissingMachineKey
                | Decision::CoordinatorRunHeaders
                | Decision::CoordinatorTimeout
                | Decision::RateLimited { .. }
                | Decision::Expired
                | Decision::Unavailable
                | Decision::Call(_)
                | Decision::Busy
                | Decision::CallEnded
                | Decision::Restarted
                | Decision::DeclarationMismatch
                | Decision::NotFound
                | Decision::CallRefused { .. } => {}
            }
            let outcome = decision.outcome();
            assert_ne!(
                decision.into_response().status().as_u16(),
                CARRIER_STATUS,
                "{outcome}"
            );
        }
        // Every status the routers write is a named constant: nothing in
        // their served source, but the carrier, builds one from a number.
        for (name, source) in [
            ("check.rs", include_str!("check.rs")),
            ("check/pass_door.rs", include_str!("check/pass_door.rs")),
        ] {
            let served = source
                .split_once("\n#[cfg(test)]\n")
                .expect("a test module")
                .0;
            let served = match served.split_once("pub async fn carry_server_error") {
                Some((before, rest)) => {
                    format!("{before}{}", rest.split_once("\n}\n").expect("its end").1)
                }
                None => served.to_owned(),
            };
            for word in [
                "FAILED_DEPENDENCY",
                "424",
                "from_u16",
                "try_from",
                "parse::<StatusCode>",
            ] {
                assert!(!served.contains(word), "{name} holds {word}");
            }
        }
        // The health routes answer 200.
        for path in ["/healthz", "/readyz"] {
            let response = harness
                .router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::OK, "{path}");
        }
    }

    #[tokio::test]
    async fn the_public_router_helper_tells_a_check_route_from_none() {
        assert!(testing::answers_404_for_check(Router::new()).await);
        let harness = Harness::new();
        assert!(!testing::answers_404_for_check(harness.router.clone()).await);
    }
}
