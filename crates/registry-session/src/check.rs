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

use std::sync::{Arc, LazyLock};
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
use registry_platform_oidc::call_context::{
    ActingForContext, CallContextCall, CallContextDetails, CallContextPerson, CallContextSigner,
    CallContextSigningError, CallContextSigningInput, SignedCallContext, ACTING_FOR_ACTOR_HEADER,
    ACTING_FOR_HEADER, MAX_CALL_CONTEXT_LIFETIME_SECS, TXN_TOKEN_HEADER,
};
use registry_platform_ratelimit::token_bucket::{TokenBucketConfig, TokenBucketLimiter};
use tokio::sync::Semaphore;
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
use crate::pass::{
    BootId, CallTimes, MintError, Pass, PassGrant, PassHolder, PassProduct, PassTable,
};
use crate::public_calls::{PublicCalls, PublicOutcome};
use crate::store::{
    random_token, well_formed_token, Access, Grant, RenewalGuard, RenewalRead, SessionKey, Store,
    StoreError, View,
};
use crate::wire::{
    problem, ProblemKind, ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE, CALL_ACTING_FOR_HEADER,
    CALL_CALLER_HEADER, CALL_ID_HEADER, CALL_PASS_HEADER, CALL_TIMEOUT_HEADER, CARRIER_STATUS,
    CLIENT_HEADER, FETCH_SITE_HEADER, ORIGIN_HEADER, SESSION_STATUS_HEADER, SOURCE_PROFILE_HEADER,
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
    /// Let a direct module call through with its bearer token and a signed
    /// `Txn-Token` context, and with a `Registry-Acting-For` header while a
    /// party is chosen.
    AllowDirectSigned(Box<DirectSignedAllow>),
    /// A signed page proof bound to Session's own credential.
    AllowFlowPage {
        authorization: BearerToken,
        context: SignedCallContext,
    },
    /// Send the browser to sign in. Holds the `Location` value.
    SignIn(String),
    /// 403 `session.refused`.
    Refused,
    /// 403 `acting-for.unsupported`: a chosen party met a destination or door
    /// that cannot carry one.
    ActingForUnsupported,
    /// 401 `session.expired`.
    Expired,
    /// A machine bearer failed an admission rule.
    MachineRefused,
    /// A machine write did not carry its caller's idempotency key.
    MissingMachineKey,
    /// The function call had no time left to start.
    FunctionTimeout,
    /// A function call exceeded its available capacity or service call budget.
    RateLimited { retry_after: u64 },
    /// 503 `session.unavailable`.
    Unavailable,
    /// 500 `session.internal`: the service cannot complete the request.
    Internal,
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

/// Direct-module allow carrying a signed `Txn-Token` context, and the party
/// header when a party is chosen.
pub struct DirectSignedAllow {
    authorization: BearerToken,
    context: SignedCallContext,
    party: Option<String>,
}

impl std::fmt::Debug for DirectSignedAllow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DirectSignedAllow")
            .field("authorization", &self.authorization)
            .field("context", &self.context)
            .field("party", &self.party.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What the check tells a function's host about one call.
pub struct CallHeaders {
    pass: Pass,
    /// 32 lower-case hex, also the trace id.
    call_id: String,
    /// [`crate::wire::CALL_CALLER_HEADER`]'s value.
    caller: String,
    /// [`crate::wire::CALL_ACTING_FOR_HEADER`]'s value, for a page's call.
    acting_for: Option<String>,
    /// The time the call has left, in milliseconds.
    timeout_milliseconds: u128,
    /// [`crate::wire::TRACEPARENT_HEADER`]'s value.
    traceparent: String,
    machine: bool,
    webhook: Option<webhook_door::WebhookHeaders>,
    public: bool,
}

impl std::fmt::Debug for CallHeaders {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CallHeaders")
            .field("pass", &self.pass)
            .field("call_id", &self.call_id)
            .field("caller", &"..")
            .field("acting_for", &"..")
            .field("timeout_milliseconds", &self.timeout_milliseconds)
            .field("traceparent", &self.traceparent)
            .finish()
    }
}

fn header_value(value: &str) -> HeaderValue {
    HeaderValue::from_str(value).expect(
        "a call header value is base64url, hex, digits, a timestamp or a verified webhook id, \
         all visible ASCII",
    )
}

/// The Envoy `ext_authz` response header naming request headers to strip before
/// forwarding upstream.
const AUTH_HEADERS_TO_REMOVE_HEADER: &str = "x-envoy-auth-headers-to-remove";

/// Build one `x-envoy-auth-headers-to-remove` value combining `base` with every
/// [`crate::wire::CALL_CONTEXT_HEADERS`] name not in `attached` once.
fn removal_header_value_excluding(base: &str, attached: &[&str]) -> HeaderValue {
    let mut list = String::from(base);
    for name in crate::wire::CALL_CONTEXT_HEADERS {
        if attached.contains(&name) {
            continue;
        }
        debug_assert!(
            !base.split(',').any(|existing| existing == name),
            "base removal list already includes {name}"
        );
        if !list.is_empty() {
            list.push(',');
        }
        list.push_str(name);
    }
    HeaderValue::from_str(&list).expect("removal header names are lowercase ASCII")
}

/// Build one `x-envoy-auth-headers-to-remove` value combining `base` with every
/// [`crate::wire::CALL_CONTEXT_HEADERS`] name once.
fn removal_header_value(base: &str) -> HeaderValue {
    removal_header_value_excluding(base, &[])
}

fn set_removed_headers(headers: &mut HeaderMap, value: &HeaderValue) {
    headers.insert(
        HeaderName::from_static(AUTH_HEADERS_TO_REMOVE_HEADER),
        value.clone(),
    );
}

fn txn_token_header_value(context: &SignedCallContext) -> HeaderValue {
    let mut value =
        HeaderValue::from_str(context.as_str()).expect("a compact JWS txn-token is visible ASCII");
    value.set_sensitive(true);
    value
}

fn acting_for_header_value(party: &str) -> HeaderValue {
    let mut value =
        HeaderValue::from_str(party).expect("a validated acting-for party UUID is visible ASCII");
    value.set_sensitive(true);
    value
}

const MODULE_ALLOW_BASE_REMOVES: &str = "cookie,registry-source-authorization";

static PAGE_ALLOW_REMOVES: LazyLock<HeaderValue> =
    LazyLock::new(|| removal_header_value("cookie,authorization,registry-source-authorization"));
static MODULE_ALLOW_REMOVES: LazyLock<HeaderValue> =
    LazyLock::new(|| removal_header_value(MODULE_ALLOW_BASE_REMOVES));
static FLOW_PAGE_REMOVES: LazyLock<HeaderValue> = LazyLock::new(|| {
    removal_header_value_excluding(MODULE_ALLOW_BASE_REMOVES, &[TXN_TOKEN_HEADER])
});
static MODULE_PARTY_ALLOW_REMOVES: LazyLock<HeaderValue> = LazyLock::new(|| {
    removal_header_value_excluding(
        MODULE_ALLOW_BASE_REMOVES,
        &[TXN_TOKEN_HEADER, ACTING_FOR_HEADER],
    )
});
static MODULE_CONTEXT_ALLOW_REMOVES: LazyLock<HeaderValue> = LazyLock::new(|| {
    removal_header_value_excluding(MODULE_ALLOW_BASE_REMOVES, &[TXN_TOKEN_HEADER])
});
static MACHINE_CALL_REMOVES: LazyLock<HeaderValue> =
    LazyLock::new(|| removal_header_value(crate::wire::MACHINE_REMOVES));
static PUBLIC_CALL_REMOVES: LazyLock<HeaderValue> = LazyLock::new(|| {
    removal_header_value(
        "authorization,cookie,forwarded,user-agent,x-forwarded-for,x-request-id,tracestate,baggage",
    )
});
static PAGE_CALL_REMOVES: LazyLock<HeaderValue> =
    LazyLock::new(|| removal_header_value("authorization"));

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
            } => (None, &*PAGE_ALLOW_REMOVES),
            Self::Allow { authorization } => (authorization, &*MODULE_ALLOW_REMOVES),
            Self::AllowFlowPage {
                authorization,
                context,
            } => {
                let mut response = Response::new(Body::empty());
                let headers = response.headers_mut();
                set_removed_headers(headers, &FLOW_PAGE_REMOVES);
                headers.insert(
                    header::AUTHORIZATION,
                    authorization.authorization_header_value(),
                );
                headers.insert(
                    HeaderName::from_static(TXN_TOKEN_HEADER),
                    txn_token_header_value(&context),
                );
                return response;
            }
            Self::AllowDirectSigned(allow) => {
                let mut response = Response::new(Body::empty());
                let headers = response.headers_mut();
                // Envoy overwrites attached headers before it applies these removals.
                set_removed_headers(
                    headers,
                    if allow.party.is_some() {
                        &MODULE_PARTY_ALLOW_REMOVES
                    } else {
                        &MODULE_CONTEXT_ALLOW_REMOVES
                    },
                );
                headers.insert(
                    header::AUTHORIZATION,
                    allow.authorization.authorization_header_value(),
                );
                headers.insert(
                    HeaderName::from_static(TXN_TOKEN_HEADER),
                    txn_token_header_value(&allow.context),
                );
                if let Some(party) = &allow.party {
                    headers.insert(
                        HeaderName::from_static(ACTING_FOR_HEADER),
                        acting_for_header_value(party),
                    );
                }
                return response;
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
            Self::ActingForUnsupported => {
                return problem(ProblemKind::ActingForUnsupported, StatusCode::FORBIDDEN);
            }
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
            Self::FunctionTimeout => {
                return problem(ProblemKind::FunctionTimeout, StatusCode::GATEWAY_TIMEOUT);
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
            Self::Internal => {
                return problem(ProblemKind::Internal, StatusCode::INTERNAL_SERVER_ERROR);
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
                set_removed_headers(
                    headers,
                    if call.machine || call.webhook.is_some() {
                        &MACHINE_CALL_REMOVES
                    } else if call.public {
                        &PUBLIC_CALL_REMOVES
                    } else {
                        &PAGE_CALL_REMOVES
                    },
                );
                if let Some(webhook) = &call.webhook {
                    webhook.attach(headers);
                }
                if let Some(acting_for) = &call.acting_for {
                    headers.insert(
                        HeaderName::from_static(CALL_ACTING_FOR_HEADER),
                        header_value(acting_for),
                    );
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
        set_removed_headers(headers, removed);
        if let Some(token) = authorization {
            headers.insert(header::AUTHORIZATION, token.authorization_header_value());
        }
        response
    }

    /// The outcome word logs carry.
    fn outcome(&self) -> &'static str {
        match self {
            Self::Allow { .. } | Self::AllowDirectSigned(_) | Self::AllowFlowPage { .. } => "allow",
            Self::SignIn(_) => "sign-in",
            Self::Refused => "refused",
            Self::ActingForUnsupported => "acting-for-unsupported",
            Self::Expired => "expired",
            Self::MachineRefused | Self::MissingMachineKey | Self::FunctionTimeout => "refused",
            Self::RateLimited { .. } => "rate-limited",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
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
const MAXIMUM_CONCURRENT_REFRESHES: usize = crate::store::RENEWAL_LIMIT;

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
    people: Option<PersonVerifier>,
    per_person: Arc<TokenBucketLimiter>,
    /// The live call passes.
    passes: Arc<PassTable>,
    service_tokens: Option<crate::service_tokens::ServiceTokens>,
    call_context_signer: Option<CallContextSigner>,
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
        let public_limiter = bucket(config.rate_limits.global_public);
        let per_person = Arc::new(bucket(config.rate_limits.per_person));
        Self {
            inner: Arc::new(Inner {
                config,
                store,
                grants,
                journal: None,
                ends: None,
                public_calls: None,
                public_limiter,
                people: None,
                per_person,
                passes,
                service_tokens: None,
                call_context_signer: None,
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

    pub(crate) fn with_people(
        mut self,
        people: PersonVerifier,
        limiter: Arc<TokenBucketLimiter>,
    ) -> Self {
        let inner =
            Arc::get_mut(&mut self.inner).expect("a checker is configured before it is cloned");
        inner.people = Some(people);
        inner.per_person = limiter;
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

    /// Attach the ES256 signer for `Txn-Token` call contexts. Only call this
    /// before the checker is cloned.
    #[must_use]
    pub fn with_call_context_signer(mut self, signer: CallContextSigner) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("a checker is configured before it is cloned")
            .call_context_signer = Some(signer);
        self
    }

    /// The configured `Txn-Token` call context signer, if any.
    #[must_use]
    pub fn call_context_signer(&self) -> Option<&CallContextSigner> {
        self.inner.call_context_signer.as_ref()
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
                if has_forbidden_call_context_header(headers)
                    || (*method != Method::GET && *method != Method::HEAD)
                {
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
        if has_forbidden_call_context_header(headers) {
            return Decision::Refused;
        }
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
        // with side effects, audited under the person. A sibling site under
        // the same registrable domain (`same-site`) is another site too.
        if matches!(route, Route::Module(_) | Route::Function(_))
            && matches!(
                single_header(headers, FETCH_SITE_HEADER),
                Ok(Some("cross-site" | "same-site")) | Err(())
            )
        {
            return Decision::Refused;
        }
        let allowed = match route {
            Route::Page(_) => read,
            // The pass door also uses module_call. Keep this restriction on
            // the browser path, before looking up or renewing a session.
            Route::Module(module) if !module.direct_browser_access => false,
            Route::Module(module) if module.product == Some(ModuleProduct::Flow) => {
                module.page_calls.is_some()
                    && flow_page::route(module, original, method)
                    && (read || same_origin_page_call(headers, &config.origin()))
            }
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
        let live = match key {
            Some(key) => match self.inner.store.read(&key, true).await {
                Ok(live) => live.map(|live| (key, live)),
                // A store that cannot be reached is never a signed-out person.
                Err(StoreError::Unavailable) => return Decision::Unavailable,
            },
            None => None,
        };
        let Some((key, live)) = live else {
            return match route {
                Route::Module(_) | Route::Function(_) => Decision::Expired,
                Route::Page(_) => sign_in(original),
            };
        };
        match route {
            Route::Page(page) if page.admits(&live.kind) => Decision::allow(None),
            Route::Page(_) => sign_in(original),
            Route::Module(module) if module.product == Some(ModuleProduct::Flow) => self
                .flow_page(module, &key, &live, deadline)
                .await
                .unwrap_or_else(|answer| answer),
            Route::Module(module) => self.direct_module_call(module, &key, &live, deadline).await,
            Route::Function(function) => {
                let (Some(call_id), Some(declaration)) = (call_id, config.declaration_digest())
                else {
                    return Decision::Unavailable;
                };
                let audit = match self.admission_audit(
                    &live,
                    function.id.as_str(),
                    call_id,
                    declaration,
                    live.acting_for.as_ref(),
                ) {
                    Ok(audit) => audit,
                    Err(answer) => return answer,
                };
                if function.admits_page(&live.kind) {
                    match self
                        .admits_page_roles(function, &key, &live, deadline)
                        .await
                    {
                        Ok(true) => {
                            return self
                                .function_call(function, &key, &live, call_id, audit)
                                .await
                        }
                        Ok(false) | Err(Decision::Refused) => {}
                        Err(answer) => {
                            let (outcome, problem) = if matches!(answer, Decision::Expired) {
                                (Outcome::Refused, ProblemKind::Expired)
                            } else {
                                (Outcome::Unavailable, ProblemKind::Unavailable)
                            };
                            return AdmitRefusal {
                                outcome,
                                problem,
                                answer,
                            }
                            .record(audit, &live.kind)
                            .await;
                        }
                    }
                }
                let refused = AdmitRefusal {
                    outcome: Outcome::Refused,
                    problem: ProblemKind::Refused,
                    answer: Decision::Refused,
                };
                refused.record(audit, &live.kind).await
            }
        }
    }

    /// The journal and the pseudonym of the person `live` names, or the answer
    /// when either is missing.
    fn caller_pseudonym(&self, live: &View) -> Result<(&Journal, String), Decision> {
        let inner = &self.inner;
        let Some(journal) = &inner.journal else {
            tracing::error!("a function call was refused: the service has no audit journal");
            return Err(Decision::Unavailable);
        };
        let Ok(pseudonym) = journal.person_at(&live.issuer, &live.subject) else {
            tracing::error!("a function call was refused: no pseudonym could be derived");
            return Err(Decision::Unavailable);
        };
        Ok((journal, pseudonym))
    }

    /// Build the journal handle, person pseudonym, and `function-admit` call
    /// facts (including any chosen acting-for pair) for one person function
    /// call. Fails closed when the journal or either keyed reference cannot be
    /// prepared.
    fn admission_audit(
        &self,
        live: &View,
        function: &str,
        call_id: &str,
        declaration: &str,
        acting_for: Option<&ActingForContext>,
    ) -> Result<AdmissionAudit<'_>, Decision> {
        let (journal, person) = self.caller_pseudonym(live)?;
        let facts = CallFacts::admission(function, call_id, declaration);
        let facts = match acting_for {
            Some(acting_for) => facts.acting_for(journal, acting_for).map_err(|_| {
                tracing::error!(
                    "a function call was refused: no acting-for reference could be derived"
                );
                Decision::Unavailable
            })?,
            None => facts,
        };
        Ok(AdmissionAudit {
            journal,
            person,
            facts,
        })
    }

    /// Mint a pass for a page's call to `function` and record the admission
    /// before the pass is given out. A call the journal cannot record does
    /// not go ahead, and its pass is released.
    async fn function_call(
        &self,
        function: &FunctionConfig,
        key: &SessionKey,
        live: &View,
        call_id: &str,
        audit: AdmissionAudit<'_>,
    ) -> Decision {
        let inner = &self.inner;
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
        let times = CallTimes::of(function, inner.passes.now());
        let grant = PassGrant {
            holder: PassHolder::Person {
                session: *key,
                kind: live.kind.clone(),
                principal: audit.person.clone(),
                acting_for: live.acting_for.clone(),
            },
            function: function.id.as_str().to_owned(),
            as_caller,
            as_service: crate::pass::PassService::declared(function),
            call_id: call_id.clone(),
            deadline: times.deadline,
            bound: times.bound,
        };
        let caller = caller_header(&live.issuer, &live.subject, &live.kind, live.claims.clone());
        let acting_for = acting_for_header(live.acting_for.as_ref());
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
                return busy.record(audit, &live.kind).await;
            }
            Err(MintError::Random(error)) => {
                tracing::error!(%error, "the operating system random source failed");
                return Decision::Unavailable;
            }
        };
        if let Err(error) = audit
            .journal
            .record_call(
                Action::FunctionAdmit,
                &live.kind,
                Some(&audit.person),
                audit.facts,
                Outcome::Ok,
                None,
            )
            .await
        {
            tracing::error!(%error, "a function call was refused: it could not be audited");
            return Decision::Unavailable;
        }
        let pass = pass.keep();
        let Some(remaining) = inner.passes.finish_admission(&pass, times.first_byte) else {
            return Decision::CallRefused {
                call_id,
                answer: Box::new(Decision::FunctionTimeout),
            };
        };
        Decision::Call(Box::new(CallHeaders {
            pass,
            call_id,
            caller,
            acting_for: Some(acting_for),
            timeout_milliseconds: remaining,
            traceparent,
            machine: false,
            webhook: None,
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
        if has_forbidden_call_context_header(headers)
            || !public_function_entry(method, headers, &inner.config.origin())
        {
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
        let times = CallTimes::of(function, inner.passes.now());
        let grant = PassGrant {
            holder: PassHolder::Public {
                declaration: declaration.to_owned(),
            },
            function: function.id.as_str().to_owned(),
            as_caller: Vec::new(),
            as_service: Some(service),
            call_id: call_id.clone(),
            deadline: times.deadline,
            bound: times.bound,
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
        let Some(remaining) = inner.passes.finish_admission(&pass, times.first_byte) else {
            // A pass that expired in the table has already counted as failed.
            return Decision::Unavailable;
        };
        Decision::Call(Box::new(CallHeaders {
            pass,
            traceparent: format!("00-{call_id}-{span}-01"),
            call_id,
            caller: URL_SAFE_NO_PAD.encode(br#"{"kind":"public","via":"public"}"#),
            acting_for: None,
            timeout_milliseconds: remaining,
            machine: false,
            webhook: None,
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

fn bucket(rate: crate::config::RateLimitConfig) -> TokenBucketLimiter {
    TokenBucketLimiter::new(TokenBucketConfig {
        requests_per_minute: rate.requests_per_minute.get(),
        burst: rate.burst.get(),
    })
    .expect("validated limits have a positive rate and burst")
}

/// Prepared journal state for a person's `function-admit` record, shared
/// between admitted calls and journaled admission refusals.
struct AdmissionAudit<'a> {
    journal: &'a Journal,
    person: String,
    facts: CallFacts,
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
    async fn record(self, audit: AdmissionAudit<'_>, kind: &str) -> Decision {
        match audit
            .journal
            .record_call(
                Action::FunctionAdmit,
                kind,
                Some(&audit.person),
                audit.facts,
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

/// Fail-closed classification of a `Txn-Token` call-context signing failure.
enum ContextSigningFailure {
    Unavailable,
    Internal,
}

/// Whether a direct page call to a module declaring `product` may carry a
/// chosen party (`breg` and `documents` only).
const fn supports_direct_acting_for(product: Option<ModuleProduct>) -> bool {
    matches!(
        product,
        Some(ModuleProduct::Breg | ModuleProduct::Documents)
    )
}

impl<G: Grants> Checker<G> {
    /// Sign a `Txn-Token` call context for `token` at explicit `issued_at` and
    /// `expires_at` timestamps, failing closed without logging any token or
    /// claim values.
    async fn sign_call_context(
        &self,
        refusal_context: &'static str,
        (input, details): (&CallContextSigningInput, &CallContextDetails),
        token: &BearerToken,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<SignedCallContext, ContextSigningFailure> {
        let Some(signer) = &self.inner.call_context_signer else {
            tracing::error!("{refusal_context}: no call context signer is configured");
            return Err(ContextSigningFailure::Internal);
        };
        let authorization = token.authorization_header_value();
        let Some(raw_bearer) = authorization
            .to_str()
            .ok()
            .and_then(|value| value.strip_prefix("Bearer "))
        else {
            tracing::error!("{refusal_context}: selected bearer could not be signed");
            return Err(ContextSigningFailure::Internal);
        };
        signer
            .sign_detailed_at(input, details, raw_bearer, issued_at, expires_at)
            .await
            .map_err(|error| match error {
                CallContextSigningError::SignerNotReady
                | CallContextSigningError::SignerMetadataMismatch
                | CallContextSigningError::SigningFailed => {
                    tracing::error!(
                        "{refusal_context}: call context signing provider is unavailable"
                    );
                    ContextSigningFailure::Unavailable
                }
                CallContextSigningError::InvalidClaims(_)
                | CallContextSigningError::InvalidBearer
                | CallContextSigningError::PayloadTooLarge
                | CallContextSigningError::TokenTooLarge => {
                    tracing::error!("{refusal_context}: call context input could not be signed");
                    ContextSigningFailure::Internal
                }
                _ => {
                    tracing::error!("{refusal_context}: call context signing failed");
                    ContextSigningFailure::Internal
                }
            })
    }

    fn module_audience_for<'a>(&'a self, module: &'a ModuleConfig, live: &View) -> Option<&'a str> {
        module
            .admits(&live.kind)
            .then(|| self.inner.config.module_audience(module))
            .flatten()
    }

    /// Whether a direct page call to `module` carries a signed context while
    /// no party is chosen. Registry Documents alone reads one, to compare the
    /// sign-in issuer of a person. Every other product refuses the shape.
    fn signs_direct_person(&self, module: &ModuleConfig) -> bool {
        module.product == Some(ModuleProduct::Documents) && self.inner.call_context_signer.is_some()
    }

    /// Direct page call to a module route. A fresh per-request `Txn-Token`
    /// bound to the selected bearer is signed while a party is chosen, and on
    /// every call to `documents` when a signing key is configured. Any other
    /// call delegates unchanged to [`Self::module_call`]. A chosen party is
    /// refused at destinations other than `breg` and `documents`, after the
    /// access checks.
    async fn direct_module_call(
        &self,
        module: &ModuleConfig,
        key: &SessionKey,
        live: &View,
        deadline: Instant,
    ) -> Decision {
        let acting_for = live.acting_for.as_ref();
        if acting_for.is_none() && !self.signs_direct_person(module) {
            return self.module_call(module, key, live, deadline).await;
        }
        let Some(audience) = self.module_audience_for(module, live) else {
            return Decision::Refused;
        };
        if acting_for.is_some() && !supports_direct_acting_for(module.product) {
            return match held_access(&self.inner.store, key, live, audience).await {
                Ok(_) => Decision::ActingForUnsupported,
                Err(decision) => decision,
            };
        }
        let decision = self.audience_call(key, live, audience, deadline).await;
        let Decision::Allow {
            authorization: Some(token),
        } = decision
        else {
            if matches!(decision, Decision::Allow { .. }) {
                tracing::error!("a direct module call was refused: the allow carried no token");
                return Decision::Unavailable;
            }
            return decision;
        };
        self.sign_direct_allow(live, audience, token, acting_for)
            .await
    }

    async fn sign_direct_allow(
        &self,
        live: &View,
        audience: &str,
        token: BearerToken,
        acting_for: Option<&ActingForContext>,
    ) -> Decision {
        let call_id = match random_call_id() {
            Ok(id) => id,
            Err(error) => {
                tracing::error!(%error, "the operating system random source failed");
                return Decision::Unavailable;
            }
        };
        let wall_now = self.inner.store.clock().wall_now();
        let issued_at = wall_now.unix_timestamp();
        let Some(expires_at) = issued_at.checked_add(MAX_CALL_CONTEXT_LIFETIME_SECS) else {
            tracing::error!("a direct module call was refused: call context expiry overflowed");
            return Decision::Internal;
        };
        let person = CallContextPerson {
            sign_in_issuer: live.issuer.clone(),
            subject: live.subject.clone(),
            sign_in: live.kind.clone(),
        };
        let input = CallContextSigningInput {
            call_id,
            audience: audience.to_owned(),
            call: match acting_for {
                Some(acting_for) => CallContextCall::DirectPageParty {
                    person,
                    acting_for: acting_for.clone(),
                },
                None => CallContextCall::DirectPage { person },
            },
        };
        let context = match self
            .sign_call_context(
                "a direct module call was refused",
                (&input, &CallContextDetails::default()),
                &token,
                issued_at,
                expires_at,
            )
            .await
        {
            Ok(context) => context,
            Err(ContextSigningFailure::Unavailable) => return Decision::Unavailable,
            Err(ContextSigningFailure::Internal) => return Decision::Internal,
        };
        // Signing uses the key file and waits on nothing outside the process,
        // so the session is not read again here. A signing provider that
        // leaves the process would make signing an outside wait, and a fresh
        // read would follow it.
        Decision::AllowDirectSigned(Box::new(DirectSignedAllow {
            authorization: token,
            context,
            party: acting_for.map(|acting_for| acting_for.party.clone()),
        }))
    }

    async fn module_call(
        &self,
        module: &ModuleConfig,
        key: &SessionKey,
        live: &View,
        deadline: Instant,
    ) -> Decision {
        let Some(audience) = self.module_audience_for(module, live) else {
            return Decision::Refused;
        };
        self.audience_call(key, live, audience, deadline).await
    }

    async fn audience_call(
        &self,
        key: &SessionKey,
        live: &View,
        audience: &str,
        deadline: Instant,
    ) -> Decision {
        match self.audience_decision(key, live, audience, deadline).await {
            Some(decision) => decision,
            // A renewal ran: the session is read again after it.
            None => single_decision(&self.inner.store, key, audience).await,
        }
    }

    /// The decision for `audience` from the read `live`, renewing its token
    /// when due. `None` when a renewal ran and the session must be read again.
    async fn audience_decision(
        &self,
        key: &SessionKey,
        live: &View,
        audience: &str,
        deadline: Instant,
    ) -> Option<Decision> {
        let access = match held_access(&self.inner.store, key, live, audience).await {
            Ok(access) => access,
            Err(decision) => return Some(decision),
        };
        match self.freshen(key, live, audience, &access, deadline).await {
            Freshness::Current => Some(Decision::allow(Some(access.token))),
            Freshness::Failed => Some(Decision::Unavailable),
            Freshness::Reread => None,
        }
    }

    /// The renewal shared by checks that attach a session's token. `access` is the
    /// token `live` holds for `audience`. It is renewed when due, in its own
    /// task under the session's renewal lock and one of the shared permits,
    /// waiting no later than `deadline`.
    pub(crate) async fn freshen(
        &self,
        key: &SessionKey,
        live: &View,
        audience: &str,
        access: &Access,
        deadline: Instant,
    ) -> Freshness {
        let inner = &self.inner;
        let now = live.now;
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
            match inner.store.try_lock_renewal(key).await {
                Ok(Some(guard)) => Some(guard),
                Ok(None) if valid => return Freshness::Current,
                Ok(None) => None,
                Err(StoreError::Unavailable) => return Freshness::Failed,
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
            held,
            deadline,
        ));
        match timeout_at(deadline, task).await {
            Ok(Err(error)) => {
                tracing::error!(panicked = error.is_panic(), "a session renewal task failed");
                Freshness::Failed
            }
            Ok(Ok(Err(StoreError::Unavailable))) => Freshness::Failed,
            Ok(Ok(Ok(()))) | Err(_) => Freshness::Reread,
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
    /// The renewal task failed, or the store could not be reached.
    Failed,
}

async fn single_decision(store: &Store, key: &SessionKey, audience: &str) -> Decision {
    match store.read(key, false).await {
        Ok(Some(live)) => view_decision(store, key, &live, audience).await,
        Ok(None) => Decision::Expired,
        Err(StoreError::Unavailable) => Decision::Unavailable,
    }
}

/// The decision for `audience` from the read `live`, with no renewal.
async fn view_decision(store: &Store, key: &SessionKey, live: &View, audience: &str) -> Decision {
    match held_access(store, key, live, audience).await {
        Ok(access) if access.expires_at > live.now => Decision::allow(Some(access.token)),
        Ok(_) => Decision::Unavailable,
        Err(decision) => decision,
    }
}

/// The token `live` holds for `audience`, or the answer when it holds none it
/// can use. A token that expired and cannot be renewed ends the session.
async fn held_access(
    store: &Store,
    key: &SessionKey,
    live: &View,
    audience: &str,
) -> Result<Access, Decision> {
    match live.grant(audience) {
        Grant::Held(access) => Ok(access),
        Grant::Missing => Err(Decision::Refused),
        Grant::Over => match store.end_expired(key).await {
            Ok(()) => Err(Decision::Expired),
            Err(StoreError::Unavailable) => Err(Decision::Unavailable),
        },
    }
}

fn renew_before(config: &RuntimeConfig) -> Duration {
    Duration::from_secs(config.session.renew_before_seconds.get())
}

/// Hold the session's renewal lock (taking it when `held` is empty), then use
/// the token another caller already renewed, or renew it. A store that cannot
/// be reached fails the caller's check.
async fn renew<G: Grants>(
    inner: Arc<Inner<G>>,
    key: SessionKey,
    audience: String,
    kind: String,
    held: Option<RenewalGuard>,
    deadline: Instant,
) -> Result<(), StoreError> {
    let _held = match held {
        Some(guard) => guard,
        None => {
            #[cfg(test)]
            inner
                .lock_requests
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let Some(guard) = inner.store.lock_renewal(&key, deadline).await? else {
                return Ok(());
            };
            guard
        }
    };
    if Instant::now() < deadline {
        renew_locked(&inner, &key, &audience, &kind).await?;
    }
    Ok(())
}

async fn renew_locked<G: Grants>(
    inner: &Inner<G>,
    key: &SessionKey,
    audience: &str,
    kind: &str,
) -> Result<(), StoreError> {
    let store = &inner.store;
    // The renewal must stay with the person the session signed in. A read
    // that fails asks the issuer nothing.
    let Some(RenewalRead {
        now,
        access,
        refresh_token,
        subject,
    }) = store.renewal_read(key, audience).await?
    else {
        return Ok(());
    };
    if now < access.renew_at(renew_before(&inner.config)) {
        return Ok(());
    }
    if access.retry_after.is_some_and(|after| after > now) {
        return Ok(());
    }
    let Ok(permit) = inner.refresh_permits.try_acquire() else {
        return Ok(());
    };
    let result = inner
        .grants
        .refresh(kind, &refresh_token, audience, &subject)
        .await;
    drop(permit);
    match result {
        Ok(renewed) => {
            let rotated = renewed.refresh_token.clone();
            match store.apply_renewed(key, audience, renewed).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(gone)) => {
                    // The session ended during the renewal. The rotated
                    // refresh token would stay live at the issuer, so it goes
                    // to the revocation queue: the renewal lock and the
                    // refresh permit are not held for the issuer.
                    if let Some(rotated) = gone.refresh_token {
                        store.revoke_later(kind, vec![rotated]);
                    }
                    Ok(())
                }
                Err(error) => {
                    // The store could not take the rotated token: it is
                    // revoked, as for a session that ended.
                    store.revoke_later(kind, rotated.into_iter().collect());
                    Err(error)
                }
            }
        }
        Err(GrantError::Refused) => {
            if let Some(session) = store.remove(key).await? {
                store.release(&session);
                record_ended(inner, &session).await;
            }
            Ok(())
        }
        Err(GrantError::Unavailable) => store.note_unavailable(key).await,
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

/// Whether a browser or function host sent any Session-owned party or
/// signed-context header. Presence alone is enough to refuse, including empty
/// values.
fn has_forbidden_call_context_header(headers: &HeaderMap) -> bool {
    headers.contains_key(ACTING_FOR_HEADER)
        || headers.contains_key(ACTING_FOR_ACTOR_HEADER)
        || headers.contains_key(TXN_TOKEN_HEADER)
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

/// The party of this one admission, as the host reads it: base64url of its
/// JSON, or of `null` for a person who acts in their own name.
fn acting_for_header(acting_for: Option<&ActingForContext>) -> String {
    let acting_for = acting_for.map(|chosen| {
        serde_json::json!({
            "register": chosen.register,
            "party": chosen.party,
        })
    });
    URL_SAFE_NO_PAD.encode(serde_json::Value::from(acting_for).to_string())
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

mod flow_page;
mod person_roles;
pub(crate) use person_roles::PersonVerifier;
pub mod pass_door;
pub use pass_door::{pass_router, PASS_CHECK_PREFIX, PRODUCTS_PREFIX};
pub(crate) mod machine_door;
mod review_door;
pub(crate) mod webhook_door;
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

/// Marks the readiness answer, which a probe reads, not Envoy.
#[derive(Clone, Copy)]
struct Readiness;

/// The check and pass listeners' answers as they leave: a 5xx goes out as
/// [`CARRIER_STATUS`] with its real status in [`SESSION_STATUS_HEADER`],
/// its body and other headers untouched, since Envoy's HTTP check client
/// drops a 5xx answer whole. Every other answer passes unchanged, and so
/// does readiness. Applied with `axum::middleware::map_response` where the
/// service builds the two routers.
pub async fn carry_server_error(mut response: Response) -> Response {
    let status = response.status();
    if status.is_server_error() && response.extensions().get::<Readiness>().is_none() {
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

/// Readiness fails with `503` only while the store cannot be reached, so a
/// journal fault never takes the gateway out with the service. Its body
/// names the journal's state, `unavailable` while a fault refuses function
/// calls and swaps, and the store's.
pub(crate) async fn readiness<G: Grants>(State(checker): State<Checker<G>>) -> Response {
    let journal = match &checker.inner.journal {
        Some(journal) => journal.state().await,
        None => "unavailable",
    };
    // Without its store the service serves no request that needs a session,
    // so readiness fails. A journal fault only shows in the body.
    let store = checker.inner.store.ready().await;
    let mut response = axum::response::IntoResponse::into_response((
        if store {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        axum::Json(serde_json::json!({
            "ready": store,
            "journal": journal,
            "store": if store { "ready" } else { "unavailable" },
        })),
    ));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.extensions_mut().insert(Readiness);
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
    use registry_platform_oidc::call_context::{
        ActingForContext, CallContextCallerKind, CallContextValidationError,
        CallContextVerificationError, CallContextVerifier, CallVia, CALL_CONTEXT_CLOCK_LEEWAY_SECS,
        MAX_CALL_CONTEXT_LIFETIME_SECS,
    };
    use serde_json::{Map, Value};
    use tower::ServiceExt;

    use super::*;
    use crate::clock::{Clock, ManualClock};
    use crate::grants::fake::FakeIssuer;
    use crate::store::{at_once, random_token, Access, AudienceGrant, ChoiceStored, Session};
    use crate::wire::{CALL_CONTEXT_HEADERS, SOURCE_AUTHORIZATION_HEADER};

    fn assert_allow_context_headers(
        label: &str,
        headers: &HeaderMap,
        expected_set: &[&str],
        expected_unrelated_removed: &[&str],
    ) {
        for name in CALL_CONTEXT_HEADERS {
            let want = usize::from(expected_set.contains(&name));
            assert_eq!(
                headers.get_all(name).iter().count(),
                want,
                "{label}: expected {want} {name} header(s)"
            );
        }
        assert_eq!(
            headers
                .get_all(AUTH_HEADERS_TO_REMOVE_HEADER)
                .iter()
                .count(),
            1,
            "{label}: expected one {AUTH_HEADERS_TO_REMOVE_HEADER} header"
        );
        let raw_removed = headers
            .get(AUTH_HEADERS_TO_REMOVE_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_else(|| panic!("{label}: {AUTH_HEADERS_TO_REMOVE_HEADER} must be ASCII"));
        let mut actual: Vec<&str> = raw_removed.split(',').collect();
        actual.sort_unstable();
        let mut expected: Vec<&str> = expected_unrelated_removed
            .iter()
            .copied()
            .chain(
                CALL_CONTEXT_HEADERS
                    .into_iter()
                    .filter(|name| !expected_set.contains(name)),
            )
            .collect();
        expected.sort_unstable();
        debug_assert!(expected.windows(2).all(|pair| pair[0] != pair[1]));
        assert!(
            actual == expected,
            "{label}: removal list mismatch (expected {} names, got {}, missing {:?})",
            expected.len(),
            actual.len(),
            expected
                .iter()
                .copied()
                .filter(|name| !actual.contains(name))
                .collect::<Vec<_>>()
        );
    }

    /// Verify an unsigned allow answer removes `expected_unrelated_removed`
    /// plus every `CALL_CONTEXT_HEADERS` member once (preserving duplicates,
    /// rejecting missing or unexpected names, and setting none of
    /// `CALL_CONTEXT_HEADERS`) without printing observed header values.
    pub(crate) fn assert_allow_removes_context_headers(
        label: &str,
        headers: &HeaderMap,
        expected_unrelated_removed: &[&str],
    ) {
        assert_allow_context_headers(label, headers, &[], expected_unrelated_removed);
    }

    /// Verify a signed no-party allow answer attaches one sensitive `txn-token`
    /// without listing it in `x-envoy-auth-headers-to-remove`, sets neither
    /// party header, and removes `expected_unrelated_removed` plus the two
    /// party headers once each, without printing observed header values.
    pub(crate) fn assert_signed_allow_context_headers(
        label: &str,
        headers: &HeaderMap,
        expected_unrelated_removed: &[&str],
    ) {
        assert_allow_context_headers(
            label,
            headers,
            &[TXN_TOKEN_HEADER],
            expected_unrelated_removed,
        );
        assert!(
            headers
                .get(TXN_TOKEN_HEADER)
                .is_some_and(HeaderValue::is_sensitive),
            "{label}: {TXN_TOKEN_HEADER} must be marked sensitive"
        );
    }

    /// Verify that when a gateway omits `CALL_CONTEXT_HEADERS` from the check
    /// request (so the door allows without refusing), applying Envoy's
    /// overwrite-then-remove order ensures every header in `expected_set` is
    /// replaced with Session's value and every other context header is removed.
    pub(crate) fn assert_unseen_caller_context_headers_overwritten_or_removed(
        label: &str,
        headers: &HeaderMap,
        expected_set: &[&str],
        expected_unrelated_removed: &[&str],
    ) {
        assert_allow_context_headers(label, headers, expected_set, expected_unrelated_removed);
        let injected_a = HeaderValue::from_static("caller-sent-1");
        let injected_b = HeaderValue::from_static("caller-sent-2");
        let mut upstream = HeaderMap::new();
        for name in CALL_CONTEXT_HEADERS {
            let header_name = HeaderName::from_static(name);
            upstream.append(header_name.clone(), injected_a.clone());
            upstream.append(header_name, injected_b.clone());
        }
        // Envoy applies allowed_upstream_headers (overwriting, never appending)
        // first, then removes names listed in x-envoy-auth-headers-to-remove.
        for name in crate::wire::CALL_CONTEXT_UPSTREAM_HEADERS {
            let mut values = headers.get_all(name).iter();
            if let Some(first) = values.next() {
                let header_name = HeaderName::from_static(name);
                upstream.remove(&header_name);
                upstream.append(header_name.clone(), first.clone());
                for extra in values {
                    upstream.append(header_name.clone(), extra.clone());
                }
            }
        }
        let removed = headers
            .get(AUTH_HEADERS_TO_REMOVE_HEADER)
            .and_then(|value| value.to_str().ok())
            .expect("removal header checked above");
        for name in removed.split(',') {
            upstream.remove(name);
        }
        for name in CALL_CONTEXT_HEADERS {
            let surviving: Vec<&HeaderValue> = upstream.get_all(name).iter().collect();
            if expected_set.contains(&name) {
                assert_eq!(
                    surviving.len(),
                    1,
                    "{label}: expected one overwritten {name} header upstream"
                );
                let expected_value = headers
                    .get(name)
                    .unwrap_or_else(|| panic!("{label}: allow missing {name}"));
                assert!(
                    surviving[0] == expected_value,
                    "{label}: upstream {name} did not match Session value"
                );
                assert!(
                    surviving[0] != injected_a && surviving[0] != injected_b,
                    "{label}: unseen caller-sent {name} reached upstream"
                );
            } else {
                assert_eq!(
                    surviving.len(),
                    0,
                    "{label}: unseen caller-sent {name} reached upstream"
                );
            }
        }
    }

    /// Verify that when a gateway omits `CALL_CONTEXT_HEADERS` from the check
    /// request (so the door allows without refusing), applying the allow
    /// answer's removal list suppresses all caller-sent context headers.
    pub(crate) fn assert_unseen_caller_context_headers_removed(
        label: &str,
        headers: &HeaderMap,
        expected_unrelated_removed: &[&str],
    ) {
        assert_unseen_caller_context_headers_overwritten_or_removed(
            label,
            headers,
            &[],
            expected_unrelated_removed,
        );
    }

    /// Verify a signed party-carrying allow answer attaches one sensitive
    /// `txn-token` and one `registry-acting-for` equal to `expected_party`
    /// without listing either in `x-envoy-auth-headers-to-remove`, sets no
    /// `registry-acting-for-actor`, and removes `expected_unrelated_removed`
    /// plus `registry-acting-for-actor` once each, without printing observed
    /// header values.
    pub(crate) fn assert_signed_party_allow_context_headers(
        label: &str,
        headers: &HeaderMap,
        expected_party: &str,
        expected_unrelated_removed: &[&str],
    ) {
        assert_unseen_caller_context_headers_overwritten_or_removed(
            label,
            headers,
            &[TXN_TOKEN_HEADER, ACTING_FOR_HEADER],
            expected_unrelated_removed,
        );
        assert!(
            headers
                .get(TXN_TOKEN_HEADER)
                .is_some_and(HeaderValue::is_sensitive),
            "{label}: {TXN_TOKEN_HEADER} must be marked sensitive"
        );
        assert!(
            headers
                .get(ACTING_FOR_HEADER)
                .and_then(|value| value.to_str().ok())
                == Some(expected_party),
            "{label}: {ACTING_FOR_HEADER} did not match chosen party"
        );
    }

    /// Build a synthetic ES256 `Txn-Token` call-context signer pinned to
    /// `trust_domain` for unit-test harnesses.
    pub(crate) fn synthetic_call_context_signer(trust_domain: &str) -> CallContextSigner {
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
        CallContextSigner::from_private_jwk(trust_domain, key).expect("call context signer")
    }

    /// Build a matching ES256 `Txn-Token` signer and verifier pinned to
    /// `trust_domain` for unit-test harnesses.
    pub(crate) fn signed_swap_keys_for(
        trust_domain: &str,
    ) -> (CallContextSigner, CallContextVerifier) {
        matching_verifier(synthetic_call_context_signer(trust_domain))
    }

    /// Build a verifier pinned to `signer`'s trust domain and public key, as a
    /// receiving product configures it.
    fn matching_verifier(signer: CallContextSigner) -> (CallContextSigner, CallContextVerifier) {
        let trust_domain = signer.trust_domain().to_owned();
        let jwks = serde_json::to_vec(&serde_json::json!({ "keys": [signer.public_jwk()] }))
            .expect("jwks bytes");
        let verifier = CallContextVerifier::from_jwks_bytes(&trust_domain, &jwks)
            .expect("call context verifier");
        (signer, verifier)
    }

    /// Build a matching ES256 `Txn-Token` signer and verifier pinned to
    /// `https://app.example` for unit-test harnesses.
    pub(crate) fn signed_swap_keys() -> (CallContextSigner, CallContextVerifier) {
        signed_swap_keys_for("https://app.example")
    }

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
            let _ = at_once(self.store.insert(&SessionKey::of_cookie(&cookie), session))
                .expect("store")
                .expect("room");
            cookie
        }

        pub(crate) fn cookie_header(&self, cookie: &str) -> String {
            format!("{SESSION_COOKIE}={cookie}")
        }

        /// The session behind `cookie`, read without touching it.
        pub(crate) fn view(&self, cookie: &str) -> Option<View> {
            at_once(self.store.read(&SessionKey::of_cookie(cookie), false)).expect("store")
        }

        /// End the session behind `cookie`, as a sign-out does.
        pub(crate) fn end(&self, cookie: &str) -> Option<Session> {
            at_once(self.store.remove(&SessionKey::of_cookie(cookie))).expect("store")
        }

        /// The refresh token a renewal of `audience` would read.
        pub(crate) fn refresh_token(
            &self,
            cookie: &str,
            audience: &str,
        ) -> crate::grants::RefreshToken {
            at_once(
                self.store
                    .renewal_read(&SessionKey::of_cookie(cookie), audience),
            )
            .expect("store")
            .map(|read| read.refresh_token)
            .expect("refresh")
        }

        /// Choose `choice` for the session behind `key`, over the choice it
        /// holds. Whether it was stored.
        pub(crate) fn choose(&self, key: &SessionKey, choice: ActingForContext) -> bool {
            let held = at_once(self.store.read(key, false))
                .expect("store")
                .and_then(|view| view.acting_for);
            at_once(self.store.set_acting_for(key, held.as_ref(), choice)).expect("store")
                == ChoiceStored::Stored
        }

        /// Clear the choice of the session behind `key`.
        pub(crate) fn clear_choice(&self, key: &SessionKey) -> Option<Option<ActingForContext>> {
            at_once(self.store.clear_acting_for(key)).expect("store")
        }

        /// The `Authorization` value the session holds for `audience`.
        pub(crate) fn bearer(&self, cookie: &str, audience: &str) -> HeaderValue {
            self.view(cookie)
                .and_then(|view| view.access(audience))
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

    type WriteHook = Box<dyn FnOnce() + Send>;

    /// An audit sink a test can read and make fail.
    #[derive(Clone, Default)]
    pub(crate) struct AuditLines {
        lines: Arc<std::sync::Mutex<Vec<u8>>>,
        failing: Arc<std::sync::atomic::AtomicBool>,
        /// While set, a write waits until [`AuditLines::resume`].
        held: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        /// Optional one-shot hook invoked once on the next write.
        next_write: Arc<std::sync::Mutex<Option<WriteHook>>>,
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
            if let Some(hook) = self.next_write.lock().expect("next_write").take() {
                hook();
            }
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

        /// Run `hook` once when the next audit line is written.
        pub(crate) fn on_next_write(&self, hook: impl FnOnce() + Send + 'static) {
            *self.next_write.lock().expect("next_write") = Some(Box::new(hook));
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

        pub(crate) fn keyed_journal(
            &self,
            config: &RuntimeConfig,
            secret_byte: u8,
        ) -> Arc<Journal> {
            let writer = registry_platform_audit::AuditWriter::from_line_sink_without_posture(
                Box::new(self.clone()),
            );
            Arc::new(crate::journal::tests::keyed_journal(
                writer,
                &config.issuer.id,
                config
                    .sign_ins
                    .iter()
                    .map(|kind| (kind.id.as_str(), kind.client_id.as_str())),
                secret_byte,
            ))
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
        /// with `text` edited as given, auditing to `lines` and carrying a
        /// synthetic `Txn-Token` call-context signer for the configured origin.
        pub(crate) fn with_functions(text: &str, lines: &AuditLines) -> Self {
            let harness =
                Self::with_config(crate::config::tests::load(text).expect("config"), None);
            let signer = synthetic_call_context_signer(&harness.config.origin());
            let journal = lines.journal(&harness.config);
            harness.journaling_with_signer(journal, Some(signer))
        }

        /// [`Harness::with_functions`] backed by a keyed audit journal.
        pub(crate) fn with_keyed_functions(
            text: &str,
            lines: &AuditLines,
            secret_byte: u8,
        ) -> Self {
            let harness =
                Self::with_config(crate::config::tests::load(text).expect("config"), None);
            let signer = synthetic_call_context_signer(&harness.config.origin());
            let journal = lines.keyed_journal(&harness.config, secret_byte);
            harness.journaling_with_signer(journal, Some(signer))
        }

        /// [`Harness::with_keyed_functions`] over a loaded [`RuntimeConfig`],
        /// with an explicit optional `Txn-Token` signer and optional
        /// `ServiceTokens` attached before the checker is cloned.
        pub(crate) fn with_keyed_functions_config(
            config: RuntimeConfig,
            lines: &AuditLines,
            secret_byte: u8,
            signer: Option<CallContextSigner>,
            service_tokens: Option<crate::service_tokens::ServiceTokens>,
        ) -> Self {
            let harness = Self::with_config(config, None);
            let journal = lines.keyed_journal(&harness.config, secret_byte);
            harness.journaling_with_signer_and_service_tokens(journal, signer, service_tokens)
        }

        /// [`Harness::with_functions`] with no `Txn-Token` call-context signer
        /// attached.
        pub(crate) fn with_functions_without_signer(text: &str, lines: &AuditLines) -> Self {
            Self::with_functions_inner(text, lines, None)
        }

        /// [`Harness::with_functions`] with a `Txn-Token` call-context signer
        /// attached before the checker is cloned into the router.
        pub(crate) fn with_functions_and_signer(
            text: &str,
            lines: &AuditLines,
            signer: CallContextSigner,
        ) -> Self {
            Self::with_functions_inner(text, lines, Some(signer))
        }

        fn with_functions_inner(
            text: &str,
            lines: &AuditLines,
            signer: Option<CallContextSigner>,
        ) -> Self {
            let harness =
                Self::with_config(crate::config::tests::load(text).expect("config"), None);
            let journal = lines.journal(&harness.config);
            harness.journaling_with_signer(journal, signer)
        }

        /// [`Harness::with_functions`] whose journal reopens a stopped writer
        /// over `lines`, at most once a second by the harness clock, carrying
        /// a synthetic `Txn-Token` call-context signer for the configured
        /// origin.
        pub(crate) fn with_functions_reopening(text: &str, lines: &AuditLines) -> Self {
            let harness =
                Self::with_config(crate::config::tests::load(text).expect("config"), None);
            let signer = synthetic_call_context_signer(&harness.config.origin());
            let journal = lines.reopening_journal(&harness.config, harness.clock.clone());
            harness.journaling_with_signer(journal, Some(signer))
        }

        fn journaling_with_signer(
            self,
            journal: Arc<Journal>,
            signer: Option<CallContextSigner>,
        ) -> Self {
            self.journaling_with_signer_and_service_tokens(journal, signer, None)
        }

        fn journaling_with_signer_and_service_tokens(
            mut self,
            journal: Arc<Journal>,
            signer: Option<CallContextSigner>,
            service_tokens: Option<crate::service_tokens::ServiceTokens>,
        ) -> Self {
            let mut checker =
                Checker::new(self.config.clone(), self.store.clone(), self.issuer.clone())
                    .with_journal(journal);
            if let Some(service_tokens) = service_tokens {
                checker = checker.with_service_tokens(service_tokens);
            }
            if let Some(signer) = signer {
                checker = checker.with_call_context_signer(signer);
            }
            self.checker = checker;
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
            let origin = self.config.origin();
            self.call(
                method,
                "/check/api/functions/renew",
                &[
                    ("cookie", &session),
                    ("registry-client", "page"),
                    ("origin", origin.as_str()),
                    ("sec-fetch-site", "same-origin"),
                ],
            )
            .await
        }
    }

    pub(crate) async fn reply(response: Response) -> Reply {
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
        assert_allow_removes_context_headers(
            "ordinary module",
            &reply.headers,
            &["cookie", "registry-source-authorization"],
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

    pub(crate) fn assert_problem(reply: &Reply, status: StatusCode, code: &str) {
        assert_eq!(reply.status, status);
        assert!(
            reply.header("content-type") == Some("application/problem+json"),
            "problem content-type must be application/problem+json"
        );
        assert!(
            reply.header("cache-control") == Some("no-store"),
            "problem cache-control must be no-store"
        );
        assert!(
            reply.header("location").is_none(),
            "problem must omit location"
        );
        assert!(
            reply.authorization().is_none(),
            "problem must omit authorization"
        );
        let body = reply.json();
        assert!(
            body["code"].as_str() == Some(code),
            "problem code mismatch (expected {code})"
        );
        assert!(
            body["status"].as_u64() == Some(u64::from(status.as_u16())),
            "problem status mismatch (expected {})",
            status.as_u16()
        );
        let suffix = code.strip_prefix("session.").expect("a session code");
        let expected_type =
            format!("https://id.registrystack.org/problems/registry-platform/session/{suffix}");
        assert!(
            body["type"].as_str() == Some(expected_type.as_str()),
            "problem type mismatch (expected {expected_type})"
        );
        assert!(
            reply.header(ANSWER_MARKER_HEADER) == Some(ANSWER_MARKER_VALUE),
            "problem must carry session answer marker"
        );
        assert!(
            body["title"]
                .as_str()
                .is_some_and(|value| !value.is_empty()),
            "problem title must be non-empty"
        );
    }

    /// A module call is allowed with a bearer token and loses its cookie; a
    /// page call carries no token and loses its cookie and any `Authorization`.
    fn assert_allowed(reply: &Reply) {
        assert_eq!(reply.status, StatusCode::OK);
        let unrelated: &[&str] = if reply.authorization().is_some() {
            &["cookie", "registry-source-authorization"]
        } else {
            &["cookie", "authorization", "registry-source-authorization"]
        };
        assert_allow_removes_context_headers("check allow", &reply.headers, unrelated);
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
        assert!(harness.view(&cookie).is_none());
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
        tokio::time::timeout(Duration::from_secs(60), async {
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

    #[tokio::test]
    async fn the_backoff_doubles_from_five_seconds_to_at_most_sixty_and_a_renewal_clears_it() {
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
        let key = SessionKey::of_cookie("c");
        let _ = store
            .insert(&key, session)
            .await
            .expect("store")
            .expect("room");
        let access = |store: &Store| {
            at_once(store.read(&key, false))
                .expect("store")
                .and_then(|view| view.access(PERSON))
                .expect("access")
        };
        assert!(access(&store).retry_after.is_none());
        for seconds in [5, 10, 20, 40, 60, 60, 60] {
            store.note_unavailable(&key).await.expect("store");
            let retry_after = access(&store).retry_after;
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
            .apply_renewed(&key, PERSON, renewed)
            .await
            .expect("store")
            .expect("stored");
        assert!(access(&store).retry_after.is_none());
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
        tokio::time::timeout(Duration::from_secs(60), async {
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
        let absolute_token = harness.refresh_token(&absolute, PERSON);
        let idle_token = harness.refresh_token(&idle, PERSON);
        // One session is used once and then left idle. The other keeps being
        // used until its absolute deadline.
        let idle_lifetime = harness.config.session.idle_lifetime_seconds();
        let used = |cookie: &str| {
            at_once(harness.store.read(&SessionKey::of_cookie(cookie), true)).expect("store")
        };
        harness.clock.advance(Duration::from_secs(1000));
        assert!(used(&absolute).is_some());
        harness
            .clock
            .advance(Duration::from_secs(idle_lifetime - 1000));
        assert!(used(&idle).is_none(), "idle for its lifetime");
        until_revoked(&harness, 1).await;
        assert!(harness.issuer.family_revoked(&idle_token));
        assert!(!harness.issuer.family_revoked(&absolute_token));
        while used(&absolute).is_some() {
            harness.clock.advance(Duration::from_secs(1000));
        }
        until_revoked(&harness, 2).await;
        assert!(harness.issuer.family_revoked(&absolute_token));
    }

    #[tokio::test]
    async fn a_refused_renewal_revokes_the_refresh_tokens_of_the_other_audiences() {
        let harness = Harness::new();
        let cookie = harness.sign_in("staff");
        let person = harness.refresh_token(&cookie, PERSON);
        let casework = harness.refresh_token(&cookie, CASEWORK);
        harness
            .issuer
            .revoke("staff", &person)
            .await
            .expect("revoked");
        harness.clock.advance(Duration::from_secs(250));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        tokio::time::timeout(Duration::from_secs(60), async {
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
        assert_allow_removes_context_headers(
            "signed-in page",
            &page.headers,
            &["cookie", "authorization", "registry-source-authorization"],
        );
        assert!(page.authorization().is_none());
        let module = harness.get(&cookie, "/check/api/registry/records").await;
        assert_allow_removes_context_headers(
            "module",
            &module.headers,
            &["cookie", "registry-source-authorization"],
        );
        assert!(module.authorization().is_some());
    }

    #[tokio::test]
    async fn a_request_another_site_started_to_a_module_is_refused_for_every_method() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let session = harness.cookie_header(&cookie);
        // A sibling site under the same registrable domain is another site.
        for site in ["cross-site", "same-site"] {
            for method in ["GET", "HEAD", "POST", "DELETE"] {
                let reply = harness
                    .call(
                        method,
                        "/check/api/registry/records",
                        &[
                            ("cookie", &session),
                            ("registry-client", "page"),
                            ("sec-fetch-site", site),
                        ],
                    )
                    .await;
                if method == "HEAD" {
                    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{site}");
                } else {
                    assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
                }
                assert!(reply.authorization().is_none(), "{site} {method}");
            }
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
        for site in ["same-origin", "none"] {
            let reply = harness
                .call(
                    "GET",
                    "/check/api/registry/records",
                    &[("cookie", &session), ("sec-fetch-site", site)],
                )
                .await;
            assert_allowed(&reply);
        }
        // A browser that sends no `Sec-Fetch-Site` still reads.
        let absent = harness
            .call(
                "GET",
                "/check/api/registry/records",
                &[("cookie", &session)],
            )
            .await;
        assert_allowed(&absent);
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
        let harness = Harness::with_functions(&public_and_signed_runtime(), &lines);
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
            assert_eq!(reply.header(CALL_ACTING_FOR_HEADER), None);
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
        let per_person_rate = harness.config.rate_limits.per_person;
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
            per_person: Arc::new(
                TokenBucketLimiter::new(TokenBucketConfig {
                    requests_per_minute: per_person_rate.requests_per_minute.get(),
                    burst: per_person_rate.burst.get(),
                })
                .expect("validated per-person limit"),
            ),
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

    #[test]
    fn page_party_header_matches_the_golden_fixture() {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/acting-for-headers.json"))
                .unwrap();
        for name in ["ownName", "party"] {
            let decoded = &fixture[name]["decoded"];
            let chosen = decoded.as_object().map(|pair| ActingForContext {
                register: pair["register"].as_str().unwrap().to_owned(),
                party: pair["party"].as_str().unwrap().to_owned(),
            });
            let header = acting_for_header(chosen.as_ref());
            assert_eq!(
                Some(header.as_str()),
                fixture[name]["header"].as_str(),
                "{name}"
            );
            let read: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
            assert_eq!(&read, decoded, "{name}");
        }
    }

    /// The party comes from the live session. What a page writes under the
    /// header's name, or in its address, changes nothing.
    #[tokio::test]
    async fn a_page_cannot_name_the_party_of_its_call() {
        let lines = AuditLines::default();
        let harness = Harness::with_keyed_functions(&functions(), &lines, ADMISSION_AUDIT_KEY);
        let choice = direct_party_choice();
        let forged = acting_for_header(Some(&ActingForContext {
            register: PERSON.to_owned(),
            party: "33333333-3333-4333-8333-333333333333".to_owned(),
        }));
        let cookie = harness.sign_in("citizen");
        for chosen in [None, Some(&choice)] {
            if let Some(chosen) = chosen {
                assert!(harness.choose(&SessionKey::of_cookie(&cookie), chosen.clone()));
            }
            let session = harness.cookie_header(&cookie);
            let origin = harness.config.origin();
            let reply = harness
                .call(
                    "POST",
                    "/check/api/functions/renew?actingFor=33333333-3333-4333-8333-333333333333",
                    &[
                        ("cookie", &session),
                        ("registry-client", "page"),
                        ("origin", origin.as_str()),
                        ("sec-fetch-site", "same-origin"),
                        (CALL_ACTING_FOR_HEADER, &forged),
                    ],
                )
                .await;
            assert_admitted_host_headers_name_only_the_admitted_party("forged", &reply, chosen);
        }
    }

    #[tokio::test]
    async fn a_page_function_admission_reads_the_store_once() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let cookie = harness.sign_in("citizen");
        let before = harness.store.reads();
        let reply = harness.function(&cookie, "POST").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(harness.store.reads() - before, 1);
    }

    #[tokio::test]
    async fn a_page_call_to_a_function_gets_a_pass_and_never_a_token() {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&functions(), &lines);
        let cookie = harness.sign_in("citizen");
        let reply = harness.function(&cookie, "POST").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.authorization(), None);
        assert_allow_removes_context_headers(
            "page function admission",
            &reply.headers,
            &["authorization"],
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
                    "claims": harness.view(&cookie).map(|view| view.claims).expect("claims"),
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
                acting_for: None,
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
        let person = harness.refresh_token(&cookie, PERSON);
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
        let original = harness.refresh_token(&cookie, PERSON);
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
            .await
            .expect("store")
            .is_some());
        harness.issuer.open_gate();
        let reply = reply(call.await.expect("task")).await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert_eq!(harness.issuer.refresh_calls(), 1);
        until_revoked(&harness, 1).await;
        assert_eq!(harness.issuer.revoke_calls(), 1);
        assert!(harness.issuer.family_revoked(&original));
    }

    /// The issuer rotated the refresh token, and the store could not take
    /// it: the rotated token is revoked, and the call fails closed.
    #[tokio::test]
    async fn a_renewal_whose_store_step_fails_revokes_the_rotated_token() {
        captured_logs();
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let original = harness.refresh_token(&cookie, PERSON);
        harness.clock.advance(Duration::from_secs(250));
        harness.issuer.close_gate();
        let call = spawn_get(&harness, &cookie, "/check/api/registry/records");
        harness.issuer.refresh_started().await;
        // The next store call is the renewal's store step.
        harness.store.fail_next();
        harness.issuer.open_gate();
        assert_problem(
            &reply_of(call).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
        );
        assert_eq!(harness.issuer.refresh_calls(), 1);
        until_revoked(&harness, 1).await;
        assert!(harness.issuer.family_revoked(&original));
        assert!(captured_logs().contains("the session store is unavailable"));
    }

    #[tokio::test]
    async fn a_module_check_reads_the_store_once() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let before = harness.store.reads();
        assert_allowed(&harness.get(&cookie, "/check/api/registry/records").await);
        assert_eq!(harness.store.reads() - before, 1, "a module check");

        // A chosen party adds a signed call context, and no read.
        let fixture = DirectCallFixture::new();
        fixture.set_party("party", &fixture.cookie);
        let session = fixture.harness.cookie_header(&fixture.cookie);
        let before = fixture.harness.store.reads();
        let reply = fixture
            .harness
            .call(
                "GET",
                DIRECT_BREG.target,
                &[
                    ("cookie", session.as_str()),
                    ("registry-client", "page"),
                    ("origin", "https://app.example"),
                    ("sec-fetch-site", "same-origin"),
                ],
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.headers.contains_key(TXN_TOKEN_HEADER));
        assert_eq!(
            fixture.harness.store.reads() - before,
            1,
            "a module check with a party"
        );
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
        let refresh = harness.refresh_token(&cookie, PERSON);
        assert!(!harness.issuer.family_revoked(&refresh));
    }

    #[tokio::test]
    async fn a_flow_page_only_reaches_start_and_own_case_routes() {
        let h = Harness::with_keyed_functions(
            &crate::config::tests::flow_pages(),
            &AuditLines::default(),
            5,
        );
        let cookie = h.sign_in("citizen");
        for path in ["v1/runs", "v1/runs?cursor=abc", "v1/runs/run-one"] {
            let target = format!("/check/api/flow/{path}");
            assert_eq!(
                h.call("GET", &target, &[]).await.status,
                StatusCode::UNAUTHORIZED
            );
            // Without a service credential no proof can be issued.
            assert_eq!(
                h.get(&cookie, &target).await.status,
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        let headers = [("cookie", h.cookie_header(&cookie))];
        let credentials = [
            ("cookie", headers[0].1.as_str()),
            (CLIENT_HEADER, "page"),
            ("origin", "https://app.example"),
        ];
        for (verb, path) in [
            ("HEAD", "v1/runs"),
            ("GET", "v1/runs/one/steps"),
            ("GET", "v1/runs?all=true"),
            ("GET", "v1/flows/leave/runs"),
            ("POST", "v1/runs/one"),
            ("POST", "v1/flows/leave/runs/cancel"),
            ("GET", "v1/runs?cursor=1&cursor=2"),
        ] {
            assert_eq!(
                h.call(verb, &format!("/check/api/flow/{path}"), &credentials)
                    .await
                    .status,
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
        let start = "/check/api/flow/v1/flows/leave/runs";
        assert_eq!(
            h.call("POST", start, &credentials).await.status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            h.call("POST", start, &credentials[..1]).await.status,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn a_check_dropped_during_a_refresh_still_stores_the_rotated_token() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let old = harness.bearer(&cookie, PERSON);
        let first_refresh = harness.refresh_token(&cookie, PERSON);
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
        tokio::time::timeout(Duration::from_secs(60), async {
            while harness.bearer(&cookie, PERSON) == old {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the renewal finished and was stored");
        let rotated = harness.refresh_token(&cookie, PERSON);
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
        let refresh = harness.refresh_token(&cookie, PERSON);
        harness
            .issuer
            .revoke("citizen", &refresh)
            .await
            .expect("revoked");
        harness.clock.advance(Duration::from_secs(250));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert!(harness.view(&cookie).is_none());
        let page = harness.get(&cookie, "/check/apply/form").await;
        assert_eq!(page.status, StatusCode::FOUND);
    }

    #[tokio::test]
    async fn a_reused_refresh_token_ends_the_session() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let refresh = harness.refresh_token(&cookie, PERSON);
        // Someone else spends the token first.
        harness
            .issuer
            .refresh("citizen", &refresh, PERSON, "person")
            .await
            .expect("spent elsewhere");
        harness.clock.advance(Duration::from_secs(250));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert!(harness.view(&cookie).is_none());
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
        assert!(harness.view(&cookie).is_some(), "the session is kept");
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
        assert!(harness.view(&cookie).is_none());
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
        let read = |harness: &Harness| {
            let live = harness.view(&cookie).expect("live");
            let access = live.access(PERSON).expect("the session holds the audience");
            (live, access)
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let (live, access) = read(&harness);
        let fresh = harness
            .checker
            .freshen(
                &SessionKey::of_cookie(&cookie),
                &live,
                PERSON,
                &access,
                deadline,
            )
            .await;
        assert!(matches!(fresh, Freshness::Current));
        assert_eq!(harness.issuer.refresh_calls(), 0);

        harness.clock.advance(Duration::from_secs(250));
        let (live, access) = read(&harness);
        let fresh = harness
            .checker
            .freshen(
                &SessionKey::of_cookie(&cookie),
                &live,
                PERSON,
                &access,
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
        limited.clock.advance(Duration::from_secs(250));
        let live = limited.view(&cookie).expect("live");
        let access = live.access(PERSON).expect("the session holds the audience");
        let fresh = limited
            .checker
            .freshen(
                &SessionKey::of_cookie(&cookie),
                &live,
                PERSON,
                &access,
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
                    acting_for: None,
                },
                function: "renew".to_owned(),
                as_caller: vec![],
                as_service: None,
                call_id: "call".to_owned(),
                deadline: harness.checker.passes().now() + Duration::from_secs(10),
                bound: harness.checker.passes().now() + Duration::from_secs(10),
            })
            .expect("minted");
        let direct_signer = synthetic_call_context_signer(&harness.config.origin());
        let direct_context = direct_signer
            .sign_at(
                &CallContextSigningInput {
                    call_id: "0123456789abcdef0123456789abcdef".to_owned(),
                    audience: PERSON.to_owned(),
                    call: CallContextCall::DirectPageParty {
                        person: CallContextPerson {
                            sign_in_issuer: "https://id.example".to_owned(),
                            subject: "subject-carrier".to_owned(),
                            sign_in: "citizen".to_owned(),
                        },
                        acting_for: direct_party_choice(),
                    },
                },
                "token-value",
                DIRECT_WALL_SECS,
                DIRECT_WALL_SECS + MAX_CALL_CONTEXT_LIFETIME_SECS,
            )
            .await
            .expect("signed direct context");
        let decisions = [
            Decision::allow(None),
            Decision::allow(Some(BearerToken::new("token-value").expect("token"))),
            Decision::AllowFlowPage {
                authorization: BearerToken::new("token-value").expect("token"),
                context: direct_context.clone(),
            },
            Decision::AllowDirectSigned(Box::new(DirectSignedAllow {
                authorization: BearerToken::new("token-value").expect("token"),
                context: direct_context,
                party: Some(DIRECT_PARTY.to_owned()),
            })),
            Decision::SignIn("/session/sign-in".to_owned()),
            Decision::Refused,
            Decision::ActingForUnsupported,
            Decision::Expired,
            Decision::MachineRefused,
            Decision::MissingMachineKey,
            Decision::FunctionTimeout,
            Decision::RateLimited { retry_after: 1 },
            Decision::Unavailable,
            Decision::Internal,
            Decision::Call(Box::new(CallHeaders {
                pass,
                call_id: "0123456789abcdef0123456789abcdef".to_owned(),
                caller: "e30".to_owned(),
                acting_for: Some("bnVsbA".to_owned()),
                timeout_milliseconds: 10,
                traceparent: "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01".to_owned(),
                machine: false,
                webhook: None,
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
                | Decision::AllowDirectSigned(_)
                | Decision::AllowFlowPage { .. }
                | Decision::SignIn(_)
                | Decision::Refused
                | Decision::ActingForUnsupported
                | Decision::MachineRefused
                | Decision::MissingMachineKey
                | Decision::FunctionTimeout
                | Decision::RateLimited { .. }
                | Decision::Expired
                | Decision::Unavailable
                | Decision::Internal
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
    async fn page_sent_party_header_is_refused_not_forwarded() {
        captured_logs();
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&public_and_signed_runtime(), &lines);
        let cookie = harness.sign_in("citizen");
        let session = harness.cookie_header(&cookie);
        // Move past the renewal threshold so an allowed module call would renew.
        harness.clock.advance(Duration::from_secs(250));

        let forbidden_cases = [
            (ACTING_FOR_HEADER, "party-header-canary"),
            (ACTING_FOR_HEADER, ""),
            (ACTING_FOR_ACTOR_HEADER, "actor-header-canary"),
            (ACTING_FOR_ACTOR_HEADER, ""),
            (TXN_TOKEN_HEADER, "txn-token-canary"),
            (TXN_TOKEN_HEADER, ""),
        ];

        for (header_name, header_value) in forbidden_cases {
            let module = harness
                .call(
                    "GET",
                    "/check/api/registry/records",
                    &[("cookie", &session), (header_name, header_value)],
                )
                .await;
            assert_problem(&module, StatusCode::FORBIDDEN, "session.refused");
            assert_eq!(module.authorization(), None, "{header_name}={header_value}");

            let signed_page = harness
                .call(
                    "GET",
                    "/check/apply/form",
                    &[("cookie", &session), (header_name, header_value)],
                )
                .await;
            assert_problem(&signed_page, StatusCode::FORBIDDEN, "session.refused");
            assert_eq!(
                signed_page.authorization(),
                None,
                "{header_name}={header_value}"
            );

            let signed_function = harness
                .call(
                    "POST",
                    "/check/api/functions/signed",
                    &[
                        ("cookie", &session),
                        ("registry-client", "page"),
                        ("origin", "https://app.example"),
                        ("sec-fetch-site", "same-origin"),
                        (header_name, header_value),
                    ],
                )
                .await;
            assert_problem(&signed_function, StatusCode::FORBIDDEN, "session.refused");
            assert_eq!(signed_function.authorization(), None);
            assert_eq!(signed_function.header("registry-call-pass"), None);
            assert!(
                signed_function.header("registry-call-id").is_some(),
                "{header_name}={header_value}"
            );

            let public_page = harness
                .call(
                    "GET",
                    "/check/find/business",
                    &[(header_name, header_value)],
                )
                .await;
            assert_problem(&public_page, StatusCode::FORBIDDEN, "session.refused");
            assert_eq!(public_page.authorization(), None);

            let public_function = harness
                .call(
                    "GET",
                    "/check/api/functions/renew",
                    &[("registry-client", "page"), (header_name, header_value)],
                )
                .await;
            assert_problem(&public_function, StatusCode::FORBIDDEN, "session.refused");
            assert_eq!(public_function.authorization(), None);
            assert_eq!(public_function.header("registry-call-pass"), None);
            assert_eq!(public_function.header("registry-call-id"), None);

            let unknown_function = harness
                .call(
                    "GET",
                    "/check/api/functions/missing",
                    &[("registry-client", "page"), (header_name, header_value)],
                )
                .await;
            assert_problem(
                &unknown_function,
                StatusCode::NOT_FOUND,
                "session.not-found",
            );
            assert_eq!(unknown_function.header("registry-call-id"), None);
        }

        // Refusals happen before renewal, pass issuance, or signed admission journaling.
        assert_eq!(harness.issuer.refresh_calls(), 0);
        assert_eq!(harness.checker.passes().live(), 0);
        assert!(lines.responses("function-admit").is_empty());

        let logs = captured_logs();
        for canary in [
            "party-header-canary",
            "actor-header-canary",
            "txn-token-canary",
        ] {
            assert!(!logs.contains(canary), "log leaked header value {canary}");
        }

        // Control paths without the forbidden headers still work normally.
        let module = harness.get(&cookie, "/check/api/registry/records").await;
        assert_allowed(&module);
        assert_eq!(
            module.authorization(),
            Some(harness.bearer(&cookie, PERSON))
        );
        assert_eq!(harness.issuer.refresh_calls(), 1);

        let signed_page = harness.get(&cookie, "/check/apply/form").await;
        assert_allowed(&signed_page);
        assert_eq!(signed_page.authorization(), None);

        let signed_function = harness
            .call(
                "POST",
                "/check/api/functions/signed",
                &[
                    ("cookie", &session),
                    ("registry-client", "page"),
                    ("origin", "https://app.example"),
                    ("sec-fetch-site", "same-origin"),
                ],
            )
            .await;
        assert_eq!(signed_function.status, StatusCode::OK);
        assert!(signed_function.header("registry-call-pass").is_some());
        assert_eq!(lines.responses("function-admit").len(), 1);

        let public_page = harness.call("GET", "/check/find/business", &[]).await;
        assert_eq!(public_page.status, StatusCode::OK);
        assert_eq!(public_page.authorization(), None);

        let public_function = harness
            .call(
                "GET",
                "/check/api/functions/renew",
                &[("registry-client", "page")],
            )
            .await;
        assert_eq!(public_function.status, StatusCode::OK);
        assert!(public_function.header("registry-call-pass").is_some());
    }

    #[tokio::test]
    async fn the_public_router_helper_tells_a_check_route_from_none() {
        assert!(testing::answers_404_for_check(Router::new()).await);
        let harness = Harness::new();
        assert!(!testing::answers_404_for_check(harness.router.clone()).await);
    }

    #[tokio::test]
    async fn checker_retains_attached_call_context_signer() {
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

        let harness = Harness::new();
        let checker = Checker::new(
            harness.config.clone(),
            harness.store.clone(),
            harness.issuer.clone(),
        );
        assert!(checker.call_context_signer().is_none());

        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
        let expected_kid = key.kid.clone().expect("fixture kid");
        let origin = harness.config.origin();
        let signer = CallContextSigner::from_private_jwk(origin.clone(), key).expect("signer");
        let checker = checker.with_call_context_signer(signer);
        let cloned = checker.clone();

        for instance in [&checker, &cloned] {
            let retained = instance
                .call_context_signer()
                .expect("checker retains call context signer");
            assert_eq!(retained.trust_domain(), origin);
            assert_eq!(retained.key_id(), expected_kid);
        }
    }

    fn public_and_signed_runtime() -> String {
        let base = crate::config::functions_tests::with_public_function();
        let runtime = base.replace(
            "pages:\n",
            "    signed:\n      prefix: /api/functions/signed\n      callers: {page: {roles: [], signIns: [citizen]}}\npages:\n  - prefix: /find/\n    public: true\n",
        );
        assert_ne!(
            runtime, base,
            "signed function and public page must be added"
        );
        format!("{runtime}{}", crate::config::tests::CALL_CONTEXT_BLOCK)
    }

    async fn check_allow_cases() -> Vec<(&'static str, HeaderMap, &'static [&'static str])> {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(&public_and_signed_runtime(), &lines);
        let cookie = harness.sign_in("citizen");
        let session = harness.cookie_header(&cookie);
        let cases: Vec<(&'static str, Reply, &'static [&'static str], bool)> = vec![
            (
                "signed-in page",
                harness.get(&cookie, "/check/apply/form").await,
                &["cookie", "authorization", "registry-source-authorization"],
                false,
            ),
            (
                "public page",
                harness.call("GET", "/check/find/business", &[]).await,
                &["cookie", "authorization", "registry-source-authorization"],
                false,
            ),
            (
                "module without chosen party",
                harness.get(&cookie, "/check/api/registry/records").await,
                &["cookie", "registry-source-authorization"],
                true,
            ),
            (
                "page function admission",
                harness
                    .call(
                        "POST",
                        "/check/api/functions/signed",
                        &[
                            ("cookie", &session),
                            ("registry-client", "page"),
                            ("origin", "https://app.example"),
                            ("sec-fetch-site", "same-origin"),
                        ],
                    )
                    .await,
                &["authorization"],
                false,
            ),
            (
                "public function admission",
                harness
                    .call(
                        "GET",
                        "/check/api/functions/renew",
                        &[("registry-client", "page")],
                    )
                    .await,
                &[
                    "authorization",
                    "cookie",
                    "forwarded",
                    "user-agent",
                    "x-forwarded-for",
                    "x-request-id",
                    "tracestate",
                    "baggage",
                ],
                false,
            ),
        ];
        cases
            .into_iter()
            .map(|(label, reply, expected_unrelated, expects_auth)| {
                assert_eq!(reply.status, StatusCode::OK, "{label}");
                assert_eq!(
                    reply.headers.get_all(header::AUTHORIZATION).iter().count(),
                    usize::from(expects_auth),
                    "{label}"
                );
                (label, reply.headers, expected_unrelated)
            })
            .collect()
    }

    #[tokio::test]
    async fn every_allow_sets_or_removes_each_context_header_never_both() {
        for (label, headers, expected_unrelated) in check_allow_cases().await {
            assert_allow_removes_context_headers(label, &headers, expected_unrelated);
        }
    }

    #[tokio::test]
    async fn caller_sent_context_header_without_refusal_never_reaches_upstream() {
        // None of these requests carry CALL_CONTEXT_HEADERS (modeling a
        // hand-written gateway that fails to forward them to the check), so
        // each returns 200 OK and must still remove all three upstream.
        for (label, headers, expected_unrelated) in check_allow_cases().await {
            assert_unseen_caller_context_headers_removed(label, &headers, expected_unrelated);
        }
    }

    #[tokio::test]
    async fn chosen_party_to_unsupported_module_is_refused_before_forwarding() {
        let base = functions();
        let runtime = base.replace(
            "functions:\n",
            concat!(
                "  - id: notifications\n",
                "    product: notifications\n",
                "    prefix: /api/notifications/\n",
                "    audience: https://notifications.example/api\n",
                "    signIns: [citizen]\n",
                "  - id: backend\n",
                "    prefix: /api/backend/\n",
                "    audience: https://backend.example/api\n",
                "    signIns: [citizen]\n",
                "functions:\n",
            ),
        );
        assert!(runtime != base, "unsupported module fixtures must be added");

        let lines = AuditLines::default();
        let harness = Harness::with_functions(&runtime, &lines);
        assert!(
            harness.checker.call_context_signer().is_some(),
            "fixture must configure the call context signer"
        );

        let cookie = harness.sign_in("citizen");
        let key = SessionKey::of_cookie(&cookie);
        let session = harness.cookie_header(&cookie);
        let (_issuer, subject) = harness
            .view(&cookie)
            .map(|view| (view.issuer, view.subject))
            .expect("signed-in person");
        let page_headers = [
            ("cookie", session.as_str()),
            ("registry-client", "page"),
            ("origin", "https://app.example"),
            ("sec-fetch-site", "same-origin"),
        ];

        let cases = [
            (
                "notifications module",
                "/check/api/notifications/messages",
                "https://notifications.example/api",
            ),
            (
                "undeclared product module",
                "/check/api/backend/items",
                "https://backend.example/api",
            ),
        ];

        for (label, target, audience) in cases {
            let allowed = harness.call("GET", target, &page_headers).await;
            assert_eq!(allowed.status, StatusCode::OK, "{label}: no-choice control");
            assert_eq!(
                allowed
                    .headers
                    .get_all(header::AUTHORIZATION)
                    .iter()
                    .count(),
                1,
                "{label}: no-choice control must attach one authorization"
            );
            assert!(
                allowed.authorization() == Some(harness.bearer(&cookie, audience)),
                "{label}: no-choice control authorization mismatch"
            );
            assert_allow_removes_context_headers(
                label,
                &allowed.headers,
                &["cookie", "registry-source-authorization"],
            );
        }
        assert!(
            lines.text().is_empty(),
            "no-choice direct module controls write no journal entries"
        );

        let party = "00000000-0000-4000-8000-000000000001";
        assert!(
            harness.choose(
                &key,
                ActingForContext {
                    register: PERSON.to_owned(),
                    party: party.to_owned(),
                },
            ),
            "live session accepts acting-for choice"
        );

        let unsupported = ProblemKind::ActingForUnsupported;
        for (label, target, audience) in cases {
            let refused = harness.call("GET", target, &page_headers).await;
            assert_eq!(
                refused.status,
                StatusCode::FORBIDDEN,
                "{label}: chosen party must be refused before forwarding"
            );
            assert!(
                refused.header("content-type") == Some("application/problem+json"),
                "{label}: refusal content-type must be application/problem+json"
            );
            assert!(
                refused.header("cache-control") == Some("no-store"),
                "{label}: refusal cache-control must be no-store"
            );
            assert!(
                refused.header(ANSWER_MARKER_HEADER) == Some(ANSWER_MARKER_VALUE),
                "{label}: refusal must carry session answer marker"
            );
            assert!(
                refused.header("location").is_none(),
                "{label}: refusal must omit location"
            );
            assert_eq!(
                refused
                    .headers
                    .get_all(header::AUTHORIZATION)
                    .iter()
                    .count(),
                0,
                "{label}: refusal must emit no authorization"
            );
            for name in CALL_CONTEXT_HEADERS {
                assert_eq!(
                    refused.headers.get_all(name).iter().count(),
                    0,
                    "{label}: refusal must emit no {name}"
                );
            }

            let body: Value = serde_json::from_slice(&refused.body)
                .unwrap_or_else(|_| panic!("{label}: refusal body must be valid JSON"));
            assert!(
                body["code"].as_str() == Some(unsupported.code().as_str()),
                "{label}: refusal problem code mismatch"
            );
            assert!(
                body["type"].as_str() == Some(unsupported.type_uri().as_str()),
                "{label}: refusal problem type mismatch"
            );
            assert!(
                body["status"].as_u64() == Some(u64::from(StatusCode::FORBIDDEN.as_u16())),
                "{label}: refusal problem status mismatch"
            );
            assert!(
                body["title"]
                    .as_str()
                    .is_some_and(|title| !title.is_empty()),
                "{label}: refusal problem title must be non-empty"
            );
            assert!(
                lines.text().is_empty(),
                "{label}: direct page refusal must write no journal entry"
            );

            let body_text = std::str::from_utf8(&refused.body)
                .unwrap_or_else(|_| panic!("{label}: refusal body must be UTF-8"));
            let bearer_header = harness.bearer(&cookie, audience);
            let raw_bearer = bearer_header
                .to_str()
                .ok()
                .and_then(|value| value.strip_prefix("Bearer "))
                .unwrap_or_else(|| panic!("{label}: session bearer header invalid"));
            for (secret_label, secret) in [
                ("cookie", cookie.as_str()),
                ("subject", subject.as_str()),
                ("bearer", raw_bearer),
                ("party", party),
            ] {
                assert!(
                    !body_text.contains(secret),
                    "{label}: refusal body leaked {secret_label}"
                );
            }
        }
    }

    pub(crate) const DOCUMENTS: &str = "https://documents.example/api";
    const DIRECT_MODULE_UNRELATED_REMOVES: &[&str] = &["cookie", "registry-source-authorization"];
    const DIRECT_WALL_SECS: i64 = 1_767_225_600;
    pub(crate) const DIRECT_PARTY: &str = "00000000-0000-4000-8000-000000000001";

    #[derive(Clone, Copy)]
    struct DirectModule {
        target: &'static str,
        audience: &'static str,
        other_audience: &'static str,
    }

    const DIRECT_BREG: DirectModule = DirectModule {
        target: "/check/api/registry/records",
        audience: PERSON,
        other_audience: DOCUMENTS,
    };
    const DIRECT_DOCUMENTS: DirectModule = DirectModule {
        target: "/check/api/documents/items",
        audience: DOCUMENTS,
        other_audience: PERSON,
    };

    fn direct_wall_time(unix_seconds: i64, millis: u64) -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp_nanos(
            i128::from(unix_seconds) * 1_000_000_000 + i128::from(millis) * 1_000_000,
        )
        .expect("valid synthetic UTC wall time")
    }

    pub(crate) fn direct_party_choice() -> ActingForContext {
        ActingForContext {
            register: PERSON.to_owned(),
            party: DIRECT_PARTY.to_owned(),
        }
    }

    pub(crate) fn raw_bearer_of<'a>(label: &str, value: &'a HeaderValue) -> &'a str {
        value
            .to_str()
            .ok()
            .and_then(|text| text.strip_prefix("Bearer "))
            .unwrap_or_else(|| panic!("{label}: Authorization must be an ASCII Bearer value"))
    }

    struct SignedDirectCall {
        call_id: String,
        token: String,
        raw_bearer: String,
    }

    struct DirectCallFixture {
        harness: Harness,
        verifier: CallContextVerifier,
        lines: AuditLines,
        cookie: String,
    }

    impl DirectCallFixture {
        fn new() -> Self {
            Self::with_keys(signed_swap_keys())
        }

        fn with_keys((signer, verifier): (CallContextSigner, CallContextVerifier)) -> Self {
            let base = functions();
            let runtime = base.replace(
                "    prefix: /api/documents/\n    audience: person\n",
                "    prefix: /api/documents/\n    audience: https://documents.example/api\n",
            );
            assert!(
                runtime != base,
                "documents module must receive its own audience"
            );
            let lines = AuditLines::default();
            let harness = Harness::with_functions_and_signer(&runtime, &lines, signer);
            assert_eq!(harness.config.origin(), verifier.trust_domain());
            assert!(
                harness.checker.call_context_signer().is_some(),
                "fixture must configure the call context signer"
            );
            harness
                .clock
                .set_wall_base(direct_wall_time(DIRECT_WALL_SECS, 0));
            let cookie = harness.sign_in("citizen");
            Self {
                harness,
                verifier,
                lines,
                cookie,
            }
        }

        fn set_party(&self, label: &str, cookie: &str) {
            assert!(
                self.harness
                    .choose(&SessionKey::of_cookie(cookie), direct_party_choice()),
                "{label}: live session accepts acting-for choice"
            );
        }

        fn clear_party(&self, cookie: &str) {
            let key = SessionKey::of_cookie(cookie);
            assert!(
                self.harness.clear_choice(&key) == Some(Some(direct_party_choice())),
                "clearing acting-for choice removes stored pair"
            );
            assert!(
                self.harness
                    .view(cookie)
                    .expect("live")
                    .acting_for
                    .is_none(),
                "cleared session holds no acting-for choice"
            );
        }

        async fn allow_module(
            &self,
            label: &str,
            method: &str,
            module: DirectModule,
            cookie: &str,
        ) -> (Reply, HeaderValue) {
            let session = self.harness.cookie_header(cookie);
            let headers = [
                ("cookie", session.as_str()),
                ("registry-client", "page"),
                ("origin", "https://app.example"),
                ("sec-fetch-site", "same-origin"),
            ];
            let reply = self.harness.call(method, module.target, &headers).await;
            assert_eq!(reply.status, StatusCode::OK, "{label}");
            assert_eq!(
                reply.headers.get_all(header::AUTHORIZATION).iter().count(),
                1,
                "{label}: expected one authorization header"
            );
            let expected_auth = self.harness.bearer(cookie, module.audience);
            assert!(
                reply.authorization().as_ref() == Some(&expected_auth),
                "{label}: bearer must stay unchanged for target audience"
            );
            assert!(
                reply.header(ANSWER_MARKER_HEADER).is_none()
                    && reply.header(TRACEPARENT_HEADER).is_none(),
                "{label}: direct allow must omit answer marker and traceparent"
            );
            (reply, expected_auth)
        }

        async fn assert_unsigned(
            &self,
            label: &str,
            method: &str,
            module: DirectModule,
            cookie: &str,
        ) {
            let (reply, _) = self.allow_module(label, method, module, cookie).await;
            assert_unseen_caller_context_headers_removed(
                label,
                &reply.headers,
                DIRECT_MODULE_UNRELATED_REMOVES,
            );
        }

        async fn assert_after_clear(&self, cookie: &str) {
            self.assert_unsigned("breg-after-clear", "GET", DIRECT_BREG, cookie)
                .await;
            self.assert_signed_person("documents-after-clear", "GET", cookie)
                .await;
        }

        /// A direct call to Registry Documents while no party is chosen: the
        /// context names the person of the session and nothing else.
        async fn assert_signed_person(&self, label: &str, method: &str, cookie: &str) {
            let (reply, expected_auth) = self
                .allow_module(label, method, DIRECT_DOCUMENTS, cookie)
                .await;
            assert_signed_allow_context_headers(
                label,
                &reply.headers,
                DIRECT_MODULE_UNRELATED_REMOVES,
            );
            let token = reply
                .headers
                .get(TXN_TOKEN_HEADER)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_else(|| panic!("{label}: {TXN_TOKEN_HEADER} must be ASCII"));
            let bearer = raw_bearer_of(label, &expected_auth);
            assert_eq!(
                self.verifier
                    .verify_token_at(token, DOCUMENTS, bearer, DIRECT_WALL_SECS),
                Err(CallContextVerificationError::InvalidClaims(
                    CallContextValidationError::MissingRequiredClaim("tctx.actingFor")
                )),
                "{label}: a product that did not ask for the shape refuses it"
            );
            let verified = self
                .verifier
                .clone()
                .accept_direct_page_without_party()
                .verify_token_at(token, DOCUMENTS, bearer, DIRECT_WALL_SECS)
                .unwrap_or_else(|err| panic!("{label}: verify failed ({})", err.reason()));
            assert!(
                verified.function.is_none()
                    && verified.service_role.is_none()
                    && verified.acting_for.is_none(),
                "{label}: the context names the person alone"
            );
            let view = self.harness.view(cookie).expect("live session person");
            let person = verified.person().expect("person subject");
            assert!(
                person.sign_in_issuer == view.issuer && person.subject == view.subject,
                "{label}: rctx person identity mismatch"
            );
        }

        async fn assert_signed(
            &self,
            label: &str,
            method: &str,
            module: DirectModule,
            cookie: &str,
            expected_iat: i64,
        ) -> SignedDirectCall {
            let (reply, expected_auth) = self.allow_module(label, method, module, cookie).await;
            assert_signed_party_allow_context_headers(
                label,
                &reply.headers,
                DIRECT_PARTY,
                DIRECT_MODULE_UNRELATED_REMOVES,
            );

            let txn_token = reply
                .headers
                .get(TXN_TOKEN_HEADER)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_else(|| panic!("{label}: {TXN_TOKEN_HEADER} must be ASCII"));
            let raw_bearer = raw_bearer_of(label, &expected_auth);
            let other_auth = self.harness.bearer(cookie, module.other_audience);
            let other_bearer = raw_bearer_of(label, &other_auth);
            assert!(
                raw_bearer != other_bearer,
                "{label}: fixture bearers must differ across audiences"
            );

            let verified = self
                .verifier
                .verify_token_at(txn_token, module.audience, raw_bearer, expected_iat)
                .unwrap_or_else(|err| panic!("{label}: verify failed ({})", err.reason()));
            for (desc, audience, bearer, expected_err) in [
                (
                    "ath must reject another audience's bearer",
                    module.audience,
                    other_bearer,
                    CallContextVerificationError::AccessTokenHashMismatch,
                ),
                (
                    "tctx.audience must reject another audience",
                    module.other_audience,
                    raw_bearer,
                    CallContextVerificationError::TargetAudienceMismatch,
                ),
            ] {
                assert_eq!(
                    self.verifier
                        .verify_token_at(txn_token, audience, bearer, expected_iat),
                    Err(expected_err),
                    "{label}: {desc}"
                );
            }

            assert!(
                verified.call_id.len() == 32
                    && verified
                        .call_id
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                    && verified.call_id != "00000000000000000000000000000000",
                "{label}: txn must be a non-zero 32-hex call id"
            );
            assert_eq!(
                (
                    verified.trust_domain.as_str(),
                    verified.audience.as_str(),
                    verified.issued_at,
                    verified.expires_at,
                ),
                (
                    self.harness.config.origin().as_str(),
                    module.audience,
                    expected_iat,
                    expected_iat + MAX_CALL_CONTEXT_LIFETIME_SECS,
                ),
                "{label}: envelope claims"
            );
            assert!(
                verified.function.is_none() && verified.service_role.is_none(),
                "{label}: direct call must omit function and serviceRole claims"
            );

            let person = verified.person().expect("person subject");
            assert_eq!(
                (
                    verified.caller_kind(),
                    verified.via(),
                    person.sign_in.as_str()
                ),
                (CallContextCallerKind::Person, CallVia::Page, "citizen"),
                "{label}: rctx caller"
            );
            let (expected_issuer, expected_subject) = self
                .harness
                .view(cookie)
                .map(|view| (view.issuer, view.subject))
                .expect("live session person");
            assert!(
                person.sign_in_issuer == expected_issuer && person.subject == expected_subject,
                "{label}: rctx person identity mismatch"
            );

            let acting_for = verified
                .acting_for
                .as_ref()
                .unwrap_or_else(|| panic!("{label}: missing tctx.actingFor"));
            assert_eq!(
                acting_for.register, PERSON,
                "{label}: tctx.actingFor.register must stay the BReg audience"
            );
            assert!(
                acting_for.party == DIRECT_PARTY,
                "{label}: tctx.actingFor.party mismatch"
            );
            let matched = verified
                .match_acting_for_header(&reply.headers, PERSON)
                .unwrap_or_else(|err| panic!("{label}: header parity failed ({})", err.reason()));
            assert!(
                matched == Some(acting_for),
                "{label}: matched acting-for header differed from verified context"
            );
            if module.audience != PERSON {
                assert_eq!(
                    verified.match_acting_for_header(&reply.headers, module.audience),
                    Err(CallContextVerificationError::ActingForRegisterMismatch),
                    "{label}: register must not equal non-BReg target audience"
                );
            }

            SignedDirectCall {
                call_id: verified.call_id,
                token: txn_token.to_owned(),
                raw_bearer: raw_bearer.to_owned(),
            }
        }

        fn assert_expiry_bounds(
            &self,
            label: &str,
            signed: &SignedDirectCall,
            audience: &str,
            iat: i64,
            stale_now: Option<i64>,
        ) {
            let exp = iat + MAX_CALL_CONTEXT_LIFETIME_SECS;
            let verify = |at| {
                self.verifier
                    .verify_token_at(&signed.token, audience, &signed.raw_bearer, at)
            };
            for (desc, at) in [
                ("at exp", exp),
                ("at exp + leeway", exp + CALL_CONTEXT_CLOCK_LEEWAY_SECS),
            ] {
                assert!(verify(at).is_ok(), "{label}: token must verify {desc}");
            }
            for (desc, at, err) in [
                (
                    "past exp + leeway",
                    Some(exp + CALL_CONTEXT_CLOCK_LEEWAY_SECS + 1),
                    CallContextValidationError::Expired,
                ),
                (
                    "at pre-correction wall time",
                    stale_now,
                    CallContextValidationError::IssuedInFuture,
                ),
            ] {
                if let Some(at) = at {
                    assert_eq!(
                        verify(at),
                        Err(CallContextVerificationError::InvalidClaims(err)),
                        "{label}: token must reject {desc}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn direct_call_to_documents_without_party_names_the_person_alone() {
        let fx = DirectCallFixture::new();
        for method in ["GET", "POST"] {
            fx.assert_signed_person("documents-no-party", method, &fx.cookie)
                .await;
        }
        assert!(
            fx.lines.text().is_empty(),
            "direct calls without a party write no journal entries"
        );
    }

    #[tokio::test]
    async fn direct_call_without_party_sends_no_context() {
        let fx = DirectCallFixture::new();
        for (label, method, module) in [
            ("breg-get-no-party", "GET", DIRECT_BREG),
            ("breg-post-no-party", "POST", DIRECT_BREG),
        ] {
            fx.assert_unsigned(label, method, module, &fx.cookie).await;
        }
        fx.set_party("citizen", &fx.cookie);
        fx.clear_party(&fx.cookie);
        fx.assert_after_clear(&fx.cookie).await;
        assert!(
            fx.lines.text().is_empty(),
            "direct calls without a party or after clear write no journal entries"
        );
    }

    /// The ML-DSA-65 opt-in end to end through the check router: Session signs
    /// the `txn-token` with the key's own algorithm, the receiving product's
    /// verifier accepts it, and the header stays inside the request-header
    /// limits on its way: Envoy's default 60 KiB request headers and hyper's
    /// HTTP/2 default 16 KiB header list (HTTP/1 allows far more).
    #[tokio::test]
    async fn direct_call_with_party_signs_an_ml_dsa_65_context_the_product_accepts() {
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

        let key = generate_private_jwk(GeneratedKeyAlgorithm::MlDsa65).expect("ML-DSA-65 key");
        let signer = CallContextSigner::from_private_jwk("https://app.example", key)
            .expect("ML-DSA-65 call context signer");
        let fx = DirectCallFixture::with_keys(matching_verifier(signer));
        fx.set_party("citizen", &fx.cookie);

        let signed = fx
            .assert_signed(
                "breg-ml-dsa-65",
                "GET",
                DIRECT_BREG,
                &fx.cookie,
                DIRECT_WALL_SECS,
            )
            .await;
        let limits = registry_platform_crypto::jws::JwsLimits {
            max_compact_bytes: signed.token.len(),
            max_header_bytes: 4096,
            max_payload_bytes: signed.token.len(),
        };
        let jws = registry_platform_crypto::jws::parse_compact_jws_for(
            &signed.token,
            &limits,
            &[registry_platform_crypto::SigningAlgorithm::MlDsa65],
        )
        .expect("compact txn-token");
        assert_eq!(
            jws.algorithm().ok(),
            Some(registry_platform_crypto::SigningAlgorithm::MlDsa65)
        );
        assert!(
            signed.token.len() < 16 * 1024,
            "an ML-DSA-65 txn-token ({} bytes) fits the smallest header limit on its path",
            signed.token.len()
        );
    }

    #[tokio::test]
    async fn direct_call_with_party_signs_per_request_with_ath_of_that_bearer() {
        let fx = DirectCallFixture::new();
        fx.set_party("citizen", &fx.cookie);

        let mut seen_call_ids = Vec::new();
        let mut seen_tokens = Vec::new();
        for (label, method, module) in [
            ("breg-first", "GET", DIRECT_BREG),
            ("breg-repeat", "POST", DIRECT_BREG),
            ("documents-with-party", "GET", DIRECT_DOCUMENTS),
        ] {
            let signed = fx
                .assert_signed(label, method, module, &fx.cookie, DIRECT_WALL_SECS)
                .await;
            assert!(
                !seen_call_ids.contains(&signed.call_id),
                "{label}: direct call must mint a fresh txn call id"
            );
            assert!(
                !seen_tokens.contains(&signed.token),
                "{label}: direct call must sign a fresh Txn-Token"
            );
            seen_call_ids.push(signed.call_id);
            seen_tokens.push(signed.token);
        }

        fx.clear_party(&fx.cookie);
        fx.assert_after_clear(&fx.cookie).await;
        assert!(
            fx.lines.text().is_empty(),
            "direct calls with a party or after clear write no journal entries"
        );
    }

    #[tokio::test]
    async fn direct_call_with_party_expires_60s_after_issue() {
        enum ClockStep {
            Keep,
            Advance(Duration),
            CorrectWall(time::OffsetDateTime),
        }

        let fx = DirectCallFixture::new();
        let short_cookie =
            fx.harness
                .sign_in_for("citizen", false, Some(Duration::from_secs(20)), None);
        for (label, cookie) in [("ordinary", &fx.cookie), ("short-bearer", &short_cookie)] {
            fx.set_party(label, cookie);
        }

        let elapsed = Duration::from_millis(15_700);
        let initial_wall = direct_wall_time(DIRECT_WALL_SECS, 0);
        let corrected_wall = direct_wall_time(DIRECT_WALL_SECS + 3_600, 250);
        for (label, step, cookie, module, iat, wall, stale_now) in [
            (
                "whole-second-breg",
                ClockStep::Keep,
                &fx.cookie,
                DIRECT_BREG,
                DIRECT_WALL_SECS,
                initial_wall,
                None,
            ),
            (
                "fractional-second-documents",
                ClockStep::Advance(elapsed),
                &fx.cookie,
                DIRECT_DOCUMENTS,
                DIRECT_WALL_SECS + 15,
                direct_wall_time(DIRECT_WALL_SECS + 15, 700),
                None,
            ),
            (
                "wall-corrected-breg",
                ClockStep::CorrectWall(corrected_wall - elapsed),
                &fx.cookie,
                DIRECT_BREG,
                DIRECT_WALL_SECS + 3_600,
                corrected_wall,
                Some(DIRECT_WALL_SECS),
            ),
            (
                "short-bearer-breg",
                ClockStep::Keep,
                &short_cookie,
                DIRECT_BREG,
                DIRECT_WALL_SECS + 3_600,
                corrected_wall,
                None,
            ),
        ] {
            match step {
                ClockStep::Keep => {}
                ClockStep::Advance(delta) => fx.harness.clock.advance(delta),
                ClockStep::CorrectWall(base) => {
                    let mono = fx.harness.clock.now();
                    fx.harness.clock.set_wall_base(base);
                    assert_eq!(fx.harness.clock.now(), mono, "{label}: monotonic clock");
                }
            }
            assert_eq!(fx.harness.clock.wall_now(), wall, "{label}: wall clock");

            let signed = fx.assert_signed(label, "GET", module, cookie, iat).await;
            fx.assert_expiry_bounds(label, &signed, module.audience, iat, stale_now);
        }

        assert!(
            fx.lines.text().is_empty(),
            "direct calls write no journal entries"
        );
    }

    pub(crate) const SIGNING_PROVIDER_ERROR_CANARY: &str = "provider-sign-failure-canary";

    /// Minimal in-memory `SigningProvider` double with a generated ES256 public
    /// key that reports a fixed readiness and always fails `sign()`.
    pub(crate) struct FailingSigningProvider {
        key_id: String,
        public_jwk: registry_platform_crypto::PublicJwk,
        readiness: registry_platform_crypto::KeyReadiness,
        sign_calls: std::sync::atomic::AtomicUsize,
    }

    impl FailingSigningProvider {
        pub(crate) fn new(readiness: registry_platform_crypto::KeyReadiness) -> Self {
            let public_jwk = registry_platform_crypto::generate_private_jwk(
                registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
            )
            .expect("ES256 key")
            .public();
            let key_id = public_jwk.kid.clone().expect("generated ES256 kid");
            Self {
                key_id,
                public_jwk,
                readiness,
                sign_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        pub(crate) fn calls(&self) -> usize {
            self.sign_calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl registry_platform_crypto::SigningProvider for FailingSigningProvider {
        fn algorithm(&self) -> registry_platform_crypto::SigningAlgorithm {
            registry_platform_crypto::SigningAlgorithm::Es256
        }
        fn key_id(&self) -> &str {
            &self.key_id
        }
        fn public_jwk(&self) -> registry_platform_crypto::PublicJwk {
            self.public_jwk.clone()
        }
        fn readiness(&self) -> registry_platform_crypto::KeyReadiness {
            self.readiness
        }
        fn sign<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _payload: &'life1 [u8],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Vec<u8>, registry_platform_crypto::SigningError>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.sign_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Err(registry_platform_crypto::SigningError::external(
                    SIGNING_PROVIDER_ERROR_CANARY,
                ))
            })
        }
    }

    #[tokio::test]
    async fn direct_call_with_party_preserves_access_checks_and_liveness_precedence() {
        let base = functions();
        let runtime = base.replace(
            "functions:\n",
            concat!(
                "  - id: staff-notifications\n",
                "    product: notifications\n",
                "    prefix: /api/staff-notifications/\n",
                "    audience: https://notifications.example/api\n",
                "    signIns: [staff]\n",
                "  - id: booking\n",
                "    product: booking\n",
                "    prefix: /api/booking/\n",
                "    audience: https://booking.example/api\n",
                "    signIns: [citizen]\n",
                "  - id: backend\n",
                "    prefix: /api/backend/\n",
                "    audience: https://backend.example/api\n",
                "    signIns: [citizen]\n",
                "functions:\n",
            ),
        );
        assert!(runtime != base, "precedence fixtures must be added");

        let lines = AuditLines::default();
        let harness = Harness::with_functions(&runtime, &lines);
        let citizen = harness.sign_in_short("citizen", Duration::from_secs(10));
        let key = SessionKey::of_cookie(&citizen);
        assert!(harness.choose(&key, direct_party_choice()));
        let cookie = harness.cookie_header(&citizen);
        let page_headers = [
            ("cookie", cookie.as_str()),
            ("registry-client", "page"),
            ("origin", "https://app.example"),
            ("sec-fetch-site", "same-origin"),
        ];

        // 1. Unadmitted sign-in kind keeps 403 session.refused (not acting-for.unsupported).
        let unadmitted = harness
            .call(
                "GET",
                "/check/api/staff-notifications/messages",
                &page_headers,
            )
            .await;
        assert_eq!(unadmitted.status, StatusCode::FORBIDDEN);
        assert_eq!(unadmitted.code(), "session.refused");
        assert!(unadmitted.authorization().is_none());

        // 2. Unsupported modules refuse without triggering an issuer refresh on a due token.
        harness.clock.advance(Duration::from_secs(6));
        for target in ["/check/api/booking/slots", "/check/api/backend/items"] {
            let refused = harness.call("GET", target, &page_headers).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{target}");
            assert_eq!(
                refused.code(),
                ProblemKind::ActingForUnsupported.code(),
                "{target}"
            );
            assert_eq!(
                refused.header(ANSWER_MARKER_HEADER),
                Some(ANSWER_MARKER_VALUE),
                "{target}"
            );
            assert!(refused.authorization().is_none(), "{target}");
            for name in CALL_CONTEXT_HEADERS {
                assert_eq!(refused.headers.get_all(name).iter().count(), 0, "{target}");
            }
        }
        assert_eq!(
            harness.issuer.refresh_calls(),
            0,
            "unsupported direct module refusal must not trigger token renewal"
        );

        // 3. Missing audience grant on an unsupported module keeps 403 session.refused.
        let grantless = random_token().expect("cookie");
        let grantless_key = SessionKey::of_cookie(&grantless);
        let _ = harness
            .store
            .insert(
                &grantless_key,
                Session::new(
                    "citizen".to_owned(),
                    "https://id.example".to_owned(),
                    "subject-grantless".to_owned(),
                    Map::new(),
                    vec![],
                    harness.clock.now() + Duration::from_secs(300),
                ),
            )
            .await
            .expect("store")
            .expect("room");
        assert!(harness.choose(&grantless_key, direct_party_choice()));
        let grantless_cookie = harness.cookie_header(&grantless);
        let missing = harness
            .call(
                "GET",
                "/check/api/booking/slots",
                &[
                    ("cookie", grantless_cookie.as_str()),
                    ("registry-client", "page"),
                    ("origin", "https://app.example"),
                    ("sec-fetch-site", "same-origin"),
                ],
            )
            .await;
        assert_eq!(missing.status, StatusCode::FORBIDDEN);
        assert_eq!(missing.code(), "session.refused");
        assert!(missing.authorization().is_none());

        assert!(
            lines.text().is_empty(),
            "direct module precedence refusals write no journal entries"
        );
    }

    #[tokio::test]
    async fn direct_call_with_party_signing_failures_fail_closed() {
        captured_logs();

        let runtime = functions();
        async fn check_failure(
            label: &str,
            harness: &Harness,
            lines: &AuditLines,
            party: &str,
            expected_status: StatusCode,
            expected_problem: ProblemKind,
            extra_secrets: &[&str],
        ) {
            let cookie = harness.sign_in("citizen");
            let key = SessionKey::of_cookie(&cookie);
            let (_issuer, subject) = harness
                .view(&cookie)
                .map(|view| (view.issuer, view.subject))
                .expect("person");
            let raw_bearer = raw_bearer_of(label, &harness.bearer(&cookie, PERSON)).to_owned();
            assert!(harness.choose(
                &key,
                ActingForContext {
                    register: PERSON.to_owned(),
                    party: party.to_owned(),
                },
            ));
            let session = harness.cookie_header(&cookie);
            let reply = harness
                .call(
                    "GET",
                    "/check/api/registry/records",
                    &[
                        ("cookie", session.as_str()),
                        ("registry-client", "page"),
                        ("origin", "https://app.example"),
                        ("sec-fetch-site", "same-origin"),
                    ],
                )
                .await;
            assert_eq!(reply.status, expected_status, "{label}: HTTP status");
            assert_eq!(reply.code(), expected_problem.code(), "{label}: code");
            assert_eq!(
                reply.header(ANSWER_MARKER_HEADER),
                Some(ANSWER_MARKER_VALUE),
                "{label}: answer marker"
            );
            assert!(reply.authorization().is_none(), "{label}: no bearer");
            for name in CALL_CONTEXT_HEADERS {
                assert_eq!(reply.headers.get_all(name).iter().count(), 0, "{label}");
            }
            let body = String::from_utf8_lossy(&reply.body);
            for secret in [
                cookie.as_str(),
                subject.as_str(),
                raw_bearer.as_str(),
                party,
            ]
            .into_iter()
            .chain(extra_secrets.iter().copied())
            {
                assert!(!body.contains(secret), "{label}: body leaked secret");
            }
            assert!(lines.text().is_empty(), "{label}: no direct journal entry");
        }

        // 1. Missing signer -> 500 session.internal.
        let lines = AuditLines::default();
        let harness = Harness::with_functions_without_signer(&runtime, &lines);
        check_failure(
            "missing signer",
            &harness,
            &lines,
            DIRECT_PARTY,
            StatusCode::INTERNAL_SERVER_ERROR,
            ProblemKind::Internal,
            &[],
        )
        .await;

        // 2. Provider not ready and provider sign failure -> 503 session.unavailable.
        for (label, readiness, expected_calls) in [
            (
                "provider not ready",
                registry_platform_crypto::KeyReadiness::NotReady,
                0usize,
            ),
            (
                "provider sign failed",
                registry_platform_crypto::KeyReadiness::Ready,
                1usize,
            ),
        ] {
            let lines = AuditLines::default();
            let provider = Arc::new(FailingSigningProvider::new(readiness));
            let signer = CallContextSigner::new("https://app.example", provider.clone())
                .expect("failing provider signer");
            let harness = Harness::with_functions_and_signer(&runtime, &lines, signer);
            check_failure(
                label,
                &harness,
                &lines,
                DIRECT_PARTY,
                StatusCode::SERVICE_UNAVAILABLE,
                ProblemKind::Unavailable,
                &[SIGNING_PROVIDER_ERROR_CANARY],
            )
            .await;
            assert_eq!(provider.calls(), expected_calls, "{label}: sign calls");
        }

        // 3. Invalid claims input (malformed party UUID stored directly) -> 500 session.internal.
        let bad_party = "not-a-valid-uuid-canary";
        let fx = DirectCallFixture::new();
        check_failure(
            "invalid signing input",
            &fx.harness,
            &fx.lines,
            bad_party,
            StatusCode::INTERNAL_SERVER_ERROR,
            ProblemKind::Internal,
            &[],
        )
        .await;

        let logs = captured_logs();
        assert!(
            !logs.contains(SIGNING_PROVIDER_ERROR_CANARY)
                && !logs.contains(DIRECT_PARTY)
                && !logs.contains(bad_party),
            "signing failure logs must not leak provider error details or party values"
        );
    }

    #[tokio::test]
    async fn direct_call_with_party_signs_renewed_bearer() {
        let fx = DirectCallFixture::new();
        let cookie = fx.harness.sign_in_short("citizen", Duration::from_secs(10));
        fx.set_party("renewed-bearer", &cookie);
        let old_auth = fx.harness.bearer(&cookie, PERSON);
        let old_bearer = raw_bearer_of("before-renewal", &old_auth).to_owned();

        // Expire the access token so module_call must renew before returning.
        fx.harness.clock.advance(Duration::from_secs(12));
        let signed = fx
            .assert_signed(
                "renewed-breg",
                "GET",
                DIRECT_BREG,
                &cookie,
                DIRECT_WALL_SECS + 12,
            )
            .await;
        assert_eq!(fx.harness.issuer.refresh_calls(), 1);
        assert!(
            signed.raw_bearer != old_bearer,
            "renewal must produce a distinct bearer"
        );
        assert_eq!(
            fx.verifier
                .verify_token_at(&signed.token, PERSON, &old_bearer, DIRECT_WALL_SECS + 12),
            Err(CallContextVerificationError::AccessTokenHashMismatch),
            "signed Txn-Token must bind ath to the renewed bearer, not the expired one"
        );
        assert!(fx.lines.text().is_empty());
    }

    pub(crate) const ADMISSION_AUDIT_KEY: u8 = 0x42;

    pub(crate) fn expected_admission_party_reference(
        secret_byte: u8,
        choice: &ActingForContext,
    ) -> String {
        let reference = registry_platform_audit::AuditProfile::production_from_secret_bytes(
            zeroize::Zeroizing::new(vec![secret_byte; 32]),
        )
        .expect("keyed audit profile")
        .key_hasher()
        .audit_reference_hash(
            "session-acting-for-v1",
            "",
            &serde_json::json!([choice.register, choice.party]).to_string(),
        )
        .expect("direct acting-for reference");
        assert!(
            reference.starts_with("hmac-sha256:"),
            "acting-for reference must use keyed hmac-sha256 prefix"
        );
        assert!(
            !reference.contains(&choice.party),
            "acting-for reference must not contain raw party UUID"
        );
        reference
    }

    pub(crate) fn assert_call_journal_party(
        label: &str,
        lines: &AuditLines,
        action: &str,
        call_id: &str,
        expected_outcome: &str,
        expected_reason: Option<&str>,
        expected_party: Option<(&str, &str)>,
    ) -> Value {
        let entries: Vec<Value> = lines
            .text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("json line"))
            .filter(|entry| {
                entry["record"]["action"] == action && entry["record"]["callId"] == call_id
            })
            .collect();
        assert_eq!(
            entries.len(),
            2,
            "{label}: expected request and response {action} entries"
        );
        let [request, response] = entries.as_slice() else {
            unreachable!();
        };
        assert_eq!(request["phase"], "request", "{label}: request phase");
        assert_eq!(response["phase"], "response", "{label}: response phase");
        assert!(request["correlation"].is_string(), "{label}: correlation");
        assert_eq!(
            request["correlation"], response["correlation"],
            "{label}: matching correlation"
        );
        assert_eq!(
            response["record"]["outcome"], expected_outcome,
            "{label}: outcome"
        );
        assert_eq!(
            response["record"].get("reason").and_then(Value::as_str),
            expected_reason,
            "{label}: reason"
        );
        for (phase, entry) in [("request", request), ("response", response)] {
            let record = &entry["record"];
            match expected_party {
                Some((register, reference)) => {
                    assert_eq!(
                        record.get("actingForRegister").and_then(Value::as_str),
                        Some(register),
                        "{label}: {phase} actingForRegister"
                    );
                    assert_eq!(
                        record.get("actingForReference").and_then(Value::as_str),
                        Some(reference),
                        "{label}: {phase} actingForReference"
                    );
                }
                None => {
                    assert!(
                        record.get("actingForRegister").is_none()
                            && record.get("actingForReference").is_none(),
                        "{label}: {phase} {action} must carry no party members"
                    );
                }
            }
        }
        response["record"].clone()
    }

    fn assert_admitted_host_headers_name_only_the_admitted_party(
        label: &str,
        reply: &Reply,
        admitted: Option<&ActingForContext>,
    ) -> String {
        assert_eq!(reply.status, StatusCode::OK, "{label}: status");
        assert!(reply.authorization().is_none(), "{label}: no bearer");
        assert_unseen_caller_context_headers_removed(label, &reply.headers, &["authorization"]);
        for (name, value) in &reply.headers {
            assert!(
                name.as_str().starts_with("registry-call-")
                    || name == "traceparent"
                    || name == AUTH_HEADERS_TO_REMOVE_HEADER
                    || name == header::CONTENT_LENGTH,
                "{label}: unexpected host header {name}"
            );
            let text = value.to_str().expect("ascii host header");
            assert!(
                !text.contains("access-"),
                "{label}: host header {name} leaked bearer"
            );
            // Only the header of the party says a register, and only the one
            // of this admission.
            if name != CALL_ACTING_FOR_HEADER {
                let decoded = URL_SAFE_NO_PAD.decode(text).unwrap_or_default();
                assert!(
                    !String::from_utf8_lossy(&decoded).contains(PERSON),
                    "{label}: host header {name} leaked the party's register"
                );
            }
        }
        let named: Vec<Value> = reply
            .headers
            .get_all(CALL_ACTING_FOR_HEADER)
            .iter()
            .map(|value| {
                let decoded = URL_SAFE_NO_PAD.decode(value).expect("base64url party");
                serde_json::from_slice(&decoded).expect("party JSON")
            })
            .collect();
        let expected = admitted.map_or(
            Value::Null,
            |chosen| serde_json::json!({"register": chosen.register, "party": chosen.party}),
        );
        assert!(
            named == [expected],
            "{label}: the host learns the party of this admission once"
        );
        reply
            .header(CALL_ID_HEADER)
            .expect("admitted call carries call id")
            .to_owned()
    }

    fn assert_refused_admission_omits_pass_bearer_context_and_party(
        label: &str,
        reply: &Reply,
        status: StatusCode,
        code: &str,
        party: &str,
    ) -> String {
        assert_problem(reply, status, code);
        assert!(
            reply.authorization().is_none(),
            "{label}: refused admission must omit bearer"
        );
        assert!(
            reply.header(CALL_PASS_HEADER).is_none(),
            "{label}: refused admission must not mint a pass"
        );
        for name in CALL_CONTEXT_HEADERS {
            assert_eq!(
                reply.headers.get_all(name).iter().count(),
                0,
                "{label}: refused admission must omit {name}"
            );
        }
        let body = String::from_utf8_lossy(&reply.body);
        assert!(
            !body.contains(party),
            "{label}: refusal body must not contain raw party"
        );
        reply
            .header(CALL_ID_HEADER)
            .expect("refused admission carries call id")
            .to_owned()
    }

    #[tokio::test]
    async fn person_function_admission_journals_chosen_party_and_omits_on_unchosen_clear_and_end() {
        let lines = AuditLines::default();
        let harness = Harness::with_keyed_functions(&functions(), &lines, ADMISSION_AUDIT_KEY);
        let choice = direct_party_choice();
        let expected_ref = expected_admission_party_reference(ADMISSION_AUDIT_KEY, &choice);

        let cookie = harness.sign_in("citizen");
        let key = SessionKey::of_cookie(&cookie);

        // 1. Unchosen session: function-admit ok carries no party members.
        let unchosen = harness.function(&cookie, "POST").await;
        let unchosen_call_id =
            assert_admitted_host_headers_name_only_the_admitted_party("unchosen", &unchosen, None);
        assert_call_journal_party(
            "unchosen",
            &lines,
            "function-admit",
            &unchosen_call_id,
            "ok",
            None,
            None,
        );

        // 2. Chosen party: function-admit ok names both pair members; host gets the party, and no bearer or context.
        assert!(harness.choose(&key, choice.clone()));
        let with_party = harness.function(&cookie, "POST").await;
        let party_call_id = assert_admitted_host_headers_name_only_the_admitted_party(
            "with-party",
            &with_party,
            Some(&choice),
        );
        let party_pass = pass_of(&with_party).to_owned();
        let party_admit = assert_call_journal_party(
            "with-party",
            &lines,
            "function-admit",
            &party_call_id,
            "ok",
            None,
            Some((PERSON, expected_ref.as_str())),
        );
        assert_eq!(party_admit["signIn"], "citizen");
        assert_eq!(party_admit["function"], "renew");
        assert_eq!(party_admit["door"], "cookie");
        assert_eq!(party_admit["via"], "page");
        assert_eq!(party_admit["callerKind"], "person");

        // 3. After clear: next admission carries no party members.
        assert!(harness.clear_choice(&key) == Some(Some(choice)));
        let cleared = harness.function(&cookie, "POST").await;
        let cleared_call_id = assert_admitted_host_headers_name_only_the_admitted_party(
            "after-clear",
            &cleared,
            None,
        );
        assert_call_journal_party(
            "after-clear",
            &lines,
            "function-admit",
            &cleared_call_id,
            "ok",
            None,
            None,
        );

        // 4. Ending the party-admitted pass writes function-end without party members.
        assert!(harness.checker.passes().release(&party_pass));
        harness.clock.advance(Duration::from_secs(10));
        harness.checker.passes().reap();
        harness.ends_settled().await;
        let end = assert_call_journal_party(
            "party-pass-end",
            &lines,
            "function-end",
            &party_call_id,
            "ok",
            None,
            None,
        );
        assert_eq!(end["ended"], "released");

        let raw = lines.text();
        assert!(!raw.contains(DIRECT_PARTY), "journal leaked raw party UUID");
        assert!(!raw.contains(&cookie), "journal leaked session cookie");
        assert!(!raw.contains("subject-"), "journal leaked raw subject");
    }

    #[tokio::test]
    async fn refused_admission_with_a_party_names_the_pair() {
        let lines = AuditLines::default();
        let harness = Harness::with_keyed_functions(&functions(), &lines, ADMISSION_AUDIT_KEY);
        let choice = direct_party_choice();
        let expected_ref = expected_admission_party_reference(ADMISSION_AUDIT_KEY, &choice);

        // 1. Known caller whose sign-in kind the function does not admit.
        let staff = harness.sign_in("staff");
        let staff_key = SessionKey::of_cookie(&staff);
        assert!(harness.choose(&staff_key, choice.clone()));
        let refused = harness.function(&staff, "POST").await;
        let refused_call_id = assert_refused_admission_omits_pass_bearer_context_and_party(
            "staff-with-party",
            &refused,
            StatusCode::FORBIDDEN,
            "session.refused",
            DIRECT_PARTY,
        );
        let refused_record = assert_call_journal_party(
            "staff-with-party",
            &lines,
            "function-admit",
            &refused_call_id,
            "refused",
            Some("refused"),
            Some((PERSON, expected_ref.as_str())),
        );
        assert_eq!(refused_record["signIn"], "staff");

        // Clearing the party omits party members from subsequent refusals.
        assert!(harness.clear_choice(&staff_key) == Some(Some(choice.clone())));
        let refused_after_clear = harness.function(&staff, "POST").await;
        let cleared_refused_call_id = assert_refused_admission_omits_pass_bearer_context_and_party(
            "staff-after-clear",
            &refused_after_clear,
            StatusCode::FORBIDDEN,
            "session.refused",
            DIRECT_PARTY,
        );
        assert_call_journal_party(
            "staff-after-clear",
            &lines,
            "function-admit",
            &cleared_refused_call_id,
            "refused",
            Some("refused"),
            None,
        );

        // 2. Known caller at the per-session bound of live passes is refused as busy.
        let citizen = harness.sign_in("citizen");
        let citizen_key = SessionKey::of_cookie(&citizen);
        for _ in 0..16 {
            assert_eq!(
                harness.function(&citizen, "POST").await.status,
                StatusCode::OK
            );
        }
        assert!(harness.choose(&citizen_key, choice));
        let busy = harness.function(&citizen, "POST").await;
        let busy_call_id = assert_refused_admission_omits_pass_bearer_context_and_party(
            "citizen-busy-with-party",
            &busy,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.busy",
            DIRECT_PARTY,
        );
        let busy_record = assert_call_journal_party(
            "citizen-busy-with-party",
            &lines,
            "function-admit",
            &busy_call_id,
            "busy",
            Some("busy"),
            Some((PERSON, expected_ref.as_str())),
        );
        assert_eq!(busy_record["signIn"], "citizen");

        // 3. Journal unavailability fails closed for both allowed and refused callers
        // without minting a pass or leaking the chosen party.
        let citizen_unavailable = harness.sign_in("citizen");
        let citizen_unavailable_key = SessionKey::of_cookie(&citizen_unavailable);
        assert!(harness.choose(&citizen_unavailable_key, direct_party_choice()));
        assert!(harness.choose(&staff_key, direct_party_choice()));
        let live_before = harness.checker.passes().live();
        lines.fail();
        let unavailable_allow = harness.function(&citizen_unavailable, "POST").await;
        assert_refused_admission_omits_pass_bearer_context_and_party(
            "citizen-journal-unavailable",
            &unavailable_allow,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
            DIRECT_PARTY,
        );
        assert_eq!(
            harness.checker.passes().live(),
            live_before,
            "failed journal write must discard the minted pass"
        );
        let unavailable_refusal = harness.function(&staff, "POST").await;
        assert_refused_admission_omits_pass_bearer_context_and_party(
            "staff-journal-unavailable",
            &unavailable_refusal,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
            DIRECT_PARTY,
        );

        assert!(
            !lines.text().contains(DIRECT_PARTY),
            "journal leaked raw party UUID"
        );
    }

    #[tokio::test]
    async fn person_pass_snapshots_acting_for_across_session_clear_and_replacement_and_redacts_debug(
    ) {
        const SECOND_PARTY: &str = "22222222-2222-4222-8222-222222222222";

        let lines = AuditLines::default();
        let harness = Harness::with_keyed_functions(&functions(), &lines, ADMISSION_AUDIT_KEY);
        let first = direct_party_choice();
        let second = ActingForContext {
            register: PERSON.to_owned(),
            party: SECOND_PARTY.to_owned(),
        };

        let cookie = harness.sign_in("citizen");
        let key = SessionKey::of_cookie(&cookie);

        // 1. Admit with first party chosen.
        assert!(harness.choose(&key, first.clone()));
        let first_reply = harness.function(&cookie, "POST").await;
        assert_admitted_host_headers_name_only_the_admitted_party(
            "snapshot-first",
            &first_reply,
            Some(&first),
        );
        let first_pass = pass_of(&first_reply).to_owned();

        let pass_acting_for = |pass: &str| match harness.checker.passes().find(pass) {
            Some(PassGrant {
                holder: PassHolder::Person { acting_for, .. },
                ..
            }) => acting_for,
            _ => panic!("expected live person pass"),
        };
        assert!(
            pass_acting_for(&first_pass).as_ref() == Some(&first),
            "first pass must snapshot the chosen party at admission"
        );

        // 2. Replacing the session's party leaves the admitted pass untouched,
        // while a new admission snapshots the replacement.
        assert!(harness.choose(&key, second.clone()));
        assert!(
            pass_acting_for(&first_pass).as_ref() == Some(&first),
            "first pass snapshot must survive session replacement"
        );
        let second_reply = harness.function(&cookie, "POST").await;
        assert_admitted_host_headers_name_only_the_admitted_party(
            "snapshot-second",
            &second_reply,
            Some(&second),
        );
        let second_pass = pass_of(&second_reply).to_owned();
        assert!(
            pass_acting_for(&second_pass).as_ref() == Some(&second),
            "second pass must snapshot the replacement party"
        );

        // 3. Clearing the session's party leaves both admitted passes untouched,
        // while a later admission snapshots None.
        assert!(harness.clear_choice(&key) == Some(Some(second.clone())));
        assert!(
            pass_acting_for(&first_pass).as_ref() == Some(&first),
            "first pass snapshot must survive session clear"
        );
        assert!(
            pass_acting_for(&second_pass).as_ref() == Some(&second),
            "second pass snapshot must survive session clear"
        );
        let cleared_reply = harness.function(&cookie, "POST").await;
        assert_admitted_host_headers_name_only_the_admitted_party(
            "snapshot-cleared",
            &cleared_reply,
            None,
        );
        let cleared_pass = pass_of(&cleared_reply).to_owned();
        assert!(
            pass_acting_for(&cleared_pass).is_none(),
            "admission after clear must snapshot no party"
        );

        // 4. Debug output at pass level must omit party and register values.
        let first_grant = harness.checker.passes().find(&first_pass).expect("live");
        let second_grant = harness.checker.passes().find(&second_pass).expect("live");
        for (surface, rendered) in [
            ("first grant compact", format!("{first_grant:?}")),
            ("first grant pretty", format!("{first_grant:#?}")),
            ("first holder compact", format!("{:?}", first_grant.holder)),
            ("first holder pretty", format!("{:#?}", first_grant.holder)),
            ("second grant compact", format!("{second_grant:?}")),
            ("second grant pretty", format!("{second_grant:#?}")),
            (
                "pass table compact",
                format!("{:?}", harness.checker.passes()),
            ),
            (
                "pass table pretty",
                format!("{:#?}", harness.checker.passes()),
            ),
        ] {
            for forbidden in [
                DIRECT_PARTY,
                SECOND_PARTY,
                PERSON,
                "ActingForContext",
                &first_pass,
                &second_pass,
            ] {
                assert!(
                    !rendered.contains(forbidden),
                    "{surface} debug leaked acting-for or pass value"
                );
            }
        }
    }
}
