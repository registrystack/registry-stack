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
use registry_platform_httputil::BearerToken;
use tokio::sync::{OwnedMutexGuard, Semaphore};
use tokio::time::{timeout_at, Instant};
use zeroize::Zeroizing;

use crate::config::{ModuleConfig, Route, RuntimeConfig, SESSION_COOKIE};
use crate::grants::{GrantError, Grants};
use crate::journal::{Action, Journal, Outcome};
use crate::store::{well_formed_token, CheckedAccess, Live, Store};
use crate::wire::{
    problem, ProblemKind, ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE, CLIENT_HEADER,
    FETCH_SITE_HEADER, ORIGIN_HEADER, SOURCE_AUTHORIZATION_HEADER, SOURCE_PROFILE_HEADER,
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
    /// Let a Casework call through with both required bearers.
    AllowPair {
        authorization: BearerToken,
        source_authorization: BearerToken,
    },
    /// Send the browser to sign in. Holds the `Location` value.
    SignIn(String),
    /// 403 `session.refused`.
    Refused,
    /// 401 `session.expired`.
    Expired,
    /// 503 `session.unavailable`.
    Unavailable,
}

impl Decision {
    fn allow(authorization: Option<BearerToken>) -> Self {
        Self::Allow { authorization }
    }

    /// The response the gateway receives.
    #[must_use]
    pub fn into_response(self) -> Response {
        let (authorization, source_authorization, removed) = match self {
            Self::Allow {
                authorization: None,
            } => (
                None,
                None,
                "cookie,authorization,registry-source-authorization",
            ),
            Self::Allow { authorization } => {
                (authorization, None, "cookie,registry-source-authorization")
            }
            Self::AllowPair {
                authorization,
                source_authorization,
            } => (Some(authorization), Some(source_authorization), "cookie"),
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
            Self::Unavailable => {
                return problem(ProblemKind::Unavailable, StatusCode::SERVICE_UNAVAILABLE);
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
        if let Some(token) = source_authorization {
            headers.insert(
                SOURCE_AUTHORIZATION_HEADER,
                token.authorization_header_value(),
            );
        }
        response
    }

    /// The outcome word logs carry.
    fn outcome(&self) -> &'static str {
        match self {
            Self::Allow { .. } | Self::AllowPair { .. } => "allow",
            Self::SignIn(_) => "sign-in",
            Self::Refused => "refused",
            Self::Expired => "expired",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What a spawned renewal reports back to the check that started it.
enum Renewal {
    Continue,
    Stop,
}

/// How many renewals may be in flight at the issuer at once, across all
/// sessions. A check that finds none free allows with its unexpired token.
const MAXIMUM_CONCURRENT_REFRESHES: usize = 32;

struct Inner<G> {
    config: Arc<RuntimeConfig>,
    store: Arc<Store>,
    grants: G,
    /// Where a session ended by a refused renewal is recorded.
    journal: Option<Arc<Journal>>,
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
        Self {
            inner: Arc::new(Inner {
                config,
                store,
                grants,
                journal: None,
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

    /// Record sessions that end because the issuer refused their renewal.
    /// Only call this before the checker is cloned.
    #[must_use]
    pub fn with_journal(mut self, journal: Arc<Journal>) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("a checker is configured before it is cloned")
            .journal = Some(journal);
        self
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
        let Some(route) = config.route(path) else {
            return Decision::Refused;
        };
        let label = match route {
            Route::Module(module) => module.id.as_str(),
            Route::Page(_) => "page",
        };
        let decision = self
            .decide_route(route, method, stripped, headers, deadline)
            .await;
        tracing::info!(
            outcome = decision.outcome(),
            module = label,
            "session check"
        );
        decision
    }

    async fn decide_route(
        &self,
        route: Route<'_>,
        method: &Method,
        original: &str,
        headers: &HeaderMap,
        deadline: Instant,
    ) -> Decision {
        let config = &self.inner.config;
        let read = method == Method::GET || method == Method::HEAD;
        // A request another site started never carries a token to a module,
        // whatever its method: it could trigger a read with side effects.
        if matches!(route, Route::Module(_))
            && matches!(
                single_header(headers, FETCH_SITE_HEADER),
                Ok(Some("cross-site")) | Err(())
            )
        {
            return Decision::Refused;
        }
        let allowed = match route {
            Route::Page(_) => read,
            Route::Module(_) => read || same_origin_page_call(headers, &config.origin()),
        };
        if !allowed {
            return Decision::Refused;
        }
        let cookie = session_cookie(headers, SESSION_COOKIE);
        let live =
            cookie.and_then(|cookie| self.inner.store.live(cookie).map(|live| (cookie, live)));
        let Some((cookie, live)) = live else {
            return match route {
                Route::Module(_) => Decision::Expired,
                Route::Page(_) => sign_in(original),
            };
        };
        match route {
            Route::Page(page) if live.kind == page.sign_in.as_str() => Decision::allow(None),
            Route::Page(_) => sign_in(original),
            Route::Module(module) => {
                self.module_call(module, cookie, &live, headers, deadline)
                    .await
            }
        }
    }

    async fn module_call(
        &self,
        module: &ModuleConfig,
        cookie: &str,
        live: &Live,
        headers: &HeaderMap,
        deadline: Instant,
    ) -> Decision {
        let inner = &self.inner;
        if !module.admits(&live.kind) {
            return Decision::Refused;
        }
        if let Some(audiences) = inner.config.paired_audiences(module) {
            match single_header(headers, SOURCE_PROFILE_HEADER) {
                Ok(None) => {}
                Ok(Some(value)) if valid_source_profile_header(value) => {
                    return self.paired_call(cookie, live, audiences, deadline).await;
                }
                _ => return Decision::Refused,
            }
        }
        let Some(audience) = inner.config.module_audience(module) else {
            return Decision::Refused;
        };
        let (now, access) = match inner.store.checked_access(cookie, [audience]) {
            CheckedAccess::Present {
                now,
                grants: [access],
            } => (now, access),
            CheckedAccess::Gone => return Decision::Expired,
            CheckedAccess::Missing => return Decision::Refused,
        };
        if now < access.renew_at(renew_before(&inner.config)) {
            return Decision::allow(Some(access.token));
        }
        // A check never waits on the issuer while its token is still valid:
        // it allows with that token while the issuer is being avoided after a
        // failure, or another check is already renewing this session.
        let valid = access.expires_at > now;
        let held = if valid && access.retry_after.is_some_and(|after| after > now) {
            return Decision::allow(Some(access.token));
        } else {
            match live.renewal.clone().try_lock_owned() {
                Ok(guard) => Some(guard),
                Err(_) if valid => {
                    return Decision::allow(Some(access.token));
                }
                Err(_) => None,
            }
        };
        // The renewal runs in its own task: if the gateway times the check out
        // and this handler is dropped, the rotated refresh token is still
        // stored.
        let task = tokio::spawn(renew(
            inner.clone(),
            Zeroizing::new(cookie.to_owned()),
            audience.to_owned(),
            live.kind.clone(),
            live.renewal.clone(),
            held,
            deadline,
        ));
        match timeout_at(deadline, task).await {
            Ok(Err(error)) => {
                tracing::error!(panicked = error.is_panic(), "a session renewal task failed");
                Decision::Unavailable
            }
            Ok(Ok(())) | Err(_) => single_decision(&inner.store, cookie, audience),
        }
    }

    async fn paired_call(
        &self,
        cookie: &str,
        live: &Live,
        audiences: [&str; 2],
        deadline: Instant,
    ) -> Decision {
        let inner = &self.inner;
        let (now, grants) = match inner.store.checked_access(cookie, audiences) {
            CheckedAccess::Present { now, grants } => (now, grants),
            CheckedAccess::Gone => return Decision::Expired,
            CheckedAccess::Missing => return Decision::Refused,
        };
        let valid = grants.iter().all(|access| access.expires_at > now);
        let renew_before = renew_before(&inner.config);
        if grants[0].retry_after.is_some_and(|after| after > now)
            || grants
                .iter()
                .all(|access| now < access.renew_at(renew_before))
        {
            return pair_decision(&inner.store, cookie, audiences);
        }
        let held = match live.renewal.clone().try_lock_owned() {
            Ok(held) => held,
            Err(_) if valid => return pair_decision(&inner.store, cookie, audiences),
            Err(_) => {
                let Ok(held) = timeout_at(deadline, live.renewal.clone().lock_owned()).await else {
                    return pair_decision(&inner.store, cookie, audiences);
                };
                held
            }
        };
        // A disconnected request drops its wait. The owner of the refresh
        // lock still settles the grant the issuer might already have rotated.
        let inner = inner.clone();
        let renewal_cookie = Zeroizing::new(cookie.to_owned());
        let renewal_audiences = audiences.map(str::to_owned);
        let kind = live.kind.clone();
        let renewal = tokio::spawn(async move {
            let _held = held;
            renew_pair(&inner, &renewal_cookie, &renewal_audiences, &kind, deadline).await;
        });
        match timeout_at(deadline, renewal).await {
            Ok(Err(error)) => {
                tracing::error!(
                    panicked = error.is_panic(),
                    "a paired session renewal task failed"
                );
                Decision::Unavailable
            }
            Ok(Ok(())) | Err(_) => pair_decision(&self.inner.store, cookie, audiences),
        }
    }
}

/// Check only header framing. Casework decides whether this source profile is
/// meaningful and authorized for the request.
fn valid_source_profile_header(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b',')
}

fn pair_decision(store: &Store, cookie: &str, audiences: [&str; 2]) -> Decision {
    match store.checked_access(cookie, audiences) {
        CheckedAccess::Gone => Decision::Expired,
        CheckedAccess::Missing => Decision::Refused,
        CheckedAccess::Present {
            now,
            grants: [primary, source],
        } if primary.expires_at > now && source.expires_at > now => Decision::AllowPair {
            authorization: primary.token,
            source_authorization: source.token,
        },
        CheckedAccess::Present { .. } => Decision::Unavailable,
    }
}

fn single_decision(store: &Store, cookie: &str, audience: &str) -> Decision {
    match store.checked_access(cookie, [audience]) {
        CheckedAccess::Gone => Decision::Expired,
        CheckedAccess::Missing => Decision::Refused,
        CheckedAccess::Present {
            now,
            grants: [access],
        } if access.expires_at > now => Decision::allow(Some(access.token)),
        CheckedAccess::Present { .. } => Decision::Unavailable,
    }
}

/// Renew at most once per audience under the session's single-flight lock.
/// Observe current expiries between attempts, since either one can pass while
/// an issuer request is in progress.
async fn renew_pair<G: Grants>(
    inner: &Inner<G>,
    cookie: &str,
    audiences: &[String; 2],
    kind: &str,
    deadline: Instant,
) {
    let audiences = audiences.each_ref().map(String::as_str);
    let early_budget = Duration::from_millis(inner.config.issuer.timeout_milliseconds.get());
    let renew_before = renew_before(&inner.config);
    let mut attempted = [false; 2];
    for _ in 0..audiences.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        let CheckedAccess::Present { now, grants } = inner.store.checked_access(cookie, audiences)
        else {
            return;
        };
        let pending = || {
            grants
                .iter()
                .enumerate()
                .filter(|(index, _)| !attempted[*index])
        };
        let next = pending()
            .find(|(_, grant)| grant.expires_at <= now)
            .or_else(|| {
                (remaining >= early_budget)
                    .then(|| pending().find(|(_, grant)| grant.renew_at(renew_before) <= now))
                    .flatten()
            });
        let Some((index, _)) = next else {
            return;
        };
        if !matches!(
            renew_locked(inner, cookie, audiences[index], kind).await,
            Renewal::Continue
        ) {
            return;
        }
        attempted[index] = true;
    }
}

fn renew_before(config: &RuntimeConfig) -> Duration {
    Duration::from_secs(config.session.renew_before_seconds.get())
}

/// Hold the session's renewal lock (taking it when `held` is empty), then use
/// the token another caller already renewed, or renew it.
async fn renew<G: Grants>(
    inner: Arc<Inner<G>>,
    cookie: Zeroizing<String>,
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
        renew_locked(&inner, &cookie, &audience, &kind).await;
    }
}

async fn renew_locked<G: Grants>(
    inner: &Inner<G>,
    cookie: &str,
    audience: &str,
    kind: &str,
) -> Renewal {
    let store = &inner.store;
    let CheckedAccess::Present {
        now,
        grants: [access],
    } = store.checked_access(cookie, [audience])
    else {
        return Renewal::Stop;
    };
    if now < access.renew_at(renew_before(&inner.config)) {
        return Renewal::Continue;
    }
    if access.retry_after.is_some_and(|after| after > now) {
        return Renewal::Stop;
    }
    let Some(refresh_token) = store.refresh_token(cookie, audience) else {
        return Renewal::Continue;
    };
    let Ok(permit) = inner.refresh_permits.try_acquire() else {
        return Renewal::Stop;
    };
    let result = inner.grants.refresh(kind, &refresh_token, audience).await;
    drop(permit);
    match result {
        Ok(renewed) => {
            match store.apply_renewed(cookie, audience, renewed) {
                Ok(()) => Renewal::Continue,
                Err(gone) => {
                    // The session ended during the renewal. The rotated
                    // refresh token would stay live at the issuer, so it goes
                    // to the revocation queue: the renewal lock and the
                    // refresh permit are not held for the issuer.
                    if let Some(rotated) = gone.refresh_token {
                        store.revoke_later(kind, vec![rotated]);
                    }
                    Renewal::Stop
                }
            }
        }
        Err(GrantError::Refused) => {
            if let Some(session) = store.remove(cookie) {
                store.release(&session);
                record_ended(inner, &session).await;
            }
            Renewal::Stop
        }
        Err(GrantError::Unavailable) => {
            store.note_unavailable(cookie);
            Renewal::Stop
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

/// The router for the check listener: the check itself, `/healthz`, `/readyz`.
pub fn check_router<G: Grants>(checker: Checker<G>) -> Router {
    Router::new()
        .route("/healthz", get(healthy))
        .route("/readyz", get(healthy))
        .fallback(check_handler::<G>)
        .with_state(checker)
}

async fn healthy() -> Response {
    let mut response = Response::new(Body::empty());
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
mod tests {
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{header, HeaderValue, Request, StatusCode};
    use serde_json::{Map, Value};
    use tower::ServiceExt;

    use super::*;
    use crate::clock::{Clock, ManualClock};
    use crate::grants::fake::FakeIssuer;
    use crate::store::{random_token, Access, AudienceGrant, Session};

    const PERSON: &str = "https://api.example/person";
    const CASEWORK: &str = "https://casework.example/api";

    struct Reply {
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Reply {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .get(name)
                .map(|value| value.to_str().expect("ascii"))
        }

        fn json(&self) -> Value {
            serde_json::from_slice(&self.body).expect("json body")
        }

        fn authorization(&self) -> Option<HeaderValue> {
            self.headers.get(header::AUTHORIZATION).cloned()
        }
    }

    struct Harness {
        clock: Arc<ManualClock>,
        issuer: Arc<FakeIssuer>,
        store: Arc<Store>,
        config: Arc<RuntimeConfig>,
        checker: Checker<Arc<FakeIssuer>>,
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
            let config = Arc::new(crate::config::tests::load(text).expect("config"));
            let clock = Arc::new(ManualClock::new());
            let issuer = FakeIssuer::new(clock.clone());
            let (ended, revoker) = crate::revoker::channel(16);
            tokio::spawn(revoker.run(issuer.clone()));
            let store = Arc::new(
                Store::new(clock.clone(), 100, 100)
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
        fn sign_in(&self, kind: &str) -> String {
            self.sign_in_with(kind, true)
        }

        fn sign_in_with(&self, kind: &str, refreshable: bool) -> String {
            self.sign_in_for(kind, refreshable, None)
        }

        /// A session whose tokens last `lifetime` instead of the issuer's.
        fn sign_in_short(&self, kind: &str, lifetime: Duration) -> String {
            self.sign_in_for(kind, true, Some(lifetime))
        }

        fn sign_in_for(&self, kind: &str, refreshable: bool, lifetime: Option<Duration>) -> String {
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
            let session = Session::new(
                kind.to_owned(),
                "https://id.example".to_owned(),
                format!("subject-{cookie}"),
                Map::new(),
                audiences,
                self.clock.now() + Duration::from_secs(lifetime),
            );
            let _ = self.store.insert(&cookie, session).expect("room");
            cookie
        }

        fn cookie_header(&self, cookie: &str) -> String {
            format!("{SESSION_COOKIE}={cookie}")
        }

        /// The `Authorization` value the session holds for `audience`.
        fn bearer(&self, cookie: &str, audience: &str) -> HeaderValue {
            self.store
                .access(cookie, audience)
                .expect("a token")
                .token
                .authorization_header_value()
        }

        fn set_lifetime(&self, cookie: &str, audience: &str, lifetime: Duration) {
            let (access_token, _, refresh_token) = self.issuer.sign_in(audience);
            self.store
                .apply_renewed(
                    cookie,
                    audience,
                    crate::grants::Renewed {
                        access_token,
                        expires_at: self.clock.now() + lifetime,
                        refresh_token: Some(refresh_token),
                    },
                )
                .expect("live session");
        }

        async fn paired_get(&self, cookie: &str) -> Reply {
            let cookie = self.cookie_header(cookie);
            self.call(
                "GET",
                "/check/api/casework/v1/review-tasks?accessProfile=staff",
                &[
                    ("cookie", &cookie),
                    (SOURCE_PROFILE_HEADER, "source-reader"),
                ],
            )
            .await
        }

        async fn call(&self, method: &str, target: &str, headers: &[(&str, &str)]) -> Reply {
            let mut request = Request::builder().method(method).uri(target);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let request = request.body(Body::empty()).expect("request");
            reply(
                self.router
                    .clone()
                    .oneshot(request)
                    .await
                    .expect("response"),
            )
            .await
        }

        /// A request with the session cookie of `cookie`.
        async fn get(&self, cookie: &str, target: &str) -> Reply {
            let header = self.cookie_header(cookie);
            self.call("GET", target, &[("cookie", &header)]).await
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
    async fn only_a_paired_casework_check_with_one_source_profile_returns_the_source_bearer() {
        const SOURCE: &str = "registry-source-authorization";
        const PROFILE: &str = "registry-source-profile";
        let harness = Harness::with_document(&crate::config::tests::paired_document());
        let cookie = harness.sign_in("staff");
        let header = harness.cookie_header(&cookie);
        let casework = "/check/api/casework/v1/review-tasks?accessProfile=staff";
        let target =
            "/check/api/casework/v1/review-tasks/72529803-64e2-4e56-8813-396c7b5c97a1/context";
        for path in [casework, target] {
            let reply = harness
                .call(
                    "GET",
                    path,
                    &[
                        ("cookie", &header),
                        (PROFILE, "source-reader"),
                        (SOURCE, "Bearer caller"),
                    ],
                )
                .await;
            assert_eq!(reply.status, StatusCode::OK);
            assert_eq!(
                reply.authorization(),
                Some(harness.bearer(&cookie, CASEWORK))
            );
            assert_eq!(
                reply.headers.get(SOURCE),
                Some(&harness.bearer(&cookie, PERSON))
            );
            assert_eq!(
                reply.header("x-envoy-auth-headers-to-remove"),
                Some("cookie")
            );
        }
        for path in [casework, "/check/api/registry/v1/records", "/check/staff/"] {
            let reply = harness
                .call(
                    "GET",
                    path,
                    &[("cookie", &header), (SOURCE, "Bearer caller")],
                )
                .await;
            assert_eq!(reply.status, StatusCode::OK);
            assert!(reply.headers.get(SOURCE).is_none());
        }
        let long = "x".repeat(129);
        for bad in [
            vec![(PROFILE, "")],
            vec![(PROFILE, " ")],
            vec![(PROFILE, "one,two")],
            vec![(PROFILE, "one\ttwo")],
            vec![(PROFILE, long.as_str())],
            vec![(PROFILE, "one"), (PROFILE, "two")],
        ] {
            let mut headers = vec![("cookie", header.as_str())];
            headers.extend(bad);
            let reply = harness.call("GET", casework, &headers).await;
            assert_problem(&reply, StatusCode::FORBIDDEN, "session.refused");
            assert!(reply.headers.get(SOURCE).is_none());
        }
        assert_eq!(harness.get(&cookie, casework).await.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn an_unavailable_expired_source_sends_neither_bearer_and_keeps_the_session() {
        let harness = Harness::with_document(&crate::config::tests::paired_document());
        let cookie = harness.sign_in("staff");
        let initial = harness.issuer.sign_in(PERSON);
        harness
            .store
            .apply_renewed(
                &cookie,
                PERSON,
                crate::grants::Renewed {
                    access_token: initial.0,
                    expires_at: harness.clock.now(),
                    refresh_token: Some(initial.2),
                },
            )
            .expect("live session");
        harness.issuer.set_unavailable(true);
        let header = harness.cookie_header(&cookie);
        let casework = "/check/api/casework/v1/review-tasks";
        let headers = [
            ("cookie", header.as_str()),
            ("registry-source-profile", "source-reader"),
        ];
        let reply = harness.call("GET", casework, &headers).await;
        assert_problem(
            &reply,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
        );
        assert!(reply.headers.get("registry-source-authorization").is_none());
        assert_eq!(harness.get(&cookie, casework).await.status, StatusCode::OK);
        assert_eq!(
            harness.call("GET", casework, &headers).await.status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(harness.issuer.refresh_calls(), 1);
    }

    #[tokio::test]
    async fn a_failed_expired_refresh_preserves_backoff_when_both_grants_are_due() {
        let harness = Harness::with_document(&crate::config::tests::paired_document());
        let cookie = harness.sign_in("staff");
        harness.set_lifetime(&cookie, PERSON, Duration::from_secs(5));
        harness.set_lifetime(&cookie, CASEWORK, Duration::from_secs(60));
        harness.clock.advance(Duration::from_secs(40));
        harness.issuer.fail_next_refresh();

        for _ in 0..2 {
            let reply = harness.paired_get(&cookie).await;
            assert_problem(
                &reply,
                StatusCode::SERVICE_UNAVAILABLE,
                "session.unavailable",
            );
            assert!(!reply.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
            assert_eq!(harness.issuer.refresh_resources(), [PERSON]);
        }

        harness.clock.advance(Duration::from_secs(5));
        let reply = harness.paired_get(&cookie).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
        assert_eq!(
            harness.issuer.refresh_resources(),
            [PERSON, PERSON, CASEWORK]
        );
    }

    #[tokio::test]
    async fn isolation_an_expired_unrefreshable_source_ends_the_session_during_backoff() {
        let harness = Harness::with_document(&crate::config::tests::paired_document());
        let cookie = harness.sign_in_with("staff", false);
        harness.set_lifetime(&cookie, CASEWORK, Duration::from_secs(900));
        let sibling = harness
            .store
            .refresh_token(&cookie, CASEWORK)
            .expect("sibling grant");
        harness.clock.advance(Duration::from_secs(301));
        harness.store.note_unavailable(&cookie);
        let reply = harness.paired_get(&cookie).await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert!(!reply.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
        assert!(harness.store.live(&cookie).is_none());
        assert_eq!(harness.issuer.refresh_calls(), 0);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !harness.issuer.family_revoked(&sibling) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a sibling grant was revoked");
    }

    #[tokio::test]
    async fn isolation_a_live_staff_session_missing_the_configured_source_is_refused() {
        let harness = Harness::with_document(&crate::config::tests::paired_document());
        let cookie = random_token().expect("cookie");
        let now = harness.clock.now();
        let (access_token, expires_at, refresh_token) = harness.issuer.sign_in(CASEWORK);
        let session = Session::new(
            "staff".to_owned(),
            "https://id.example".to_owned(),
            "fixture-staff".to_owned(),
            Map::new(),
            vec![AudienceGrant {
                audience: CASEWORK.to_owned(),
                access_token,
                expires_at,
                issued_at: now,
                refresh_token: Some(refresh_token),
            }],
            now + Duration::from_secs(900),
        );
        let _ = harness.store.insert(&cookie, session).expect("room");
        let refused = harness.paired_get(&cookie).await;
        assert_problem(&refused, StatusCode::FORBIDDEN, "session.refused");
        assert!(!refused.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
        assert!(harness.store.live(&cookie).is_some());
        assert_eq!(harness.issuer.refresh_calls(), 0);
        assert_eq!(
            harness
                .get(&cookie, "/check/api/casework/v1/review-tasks")
                .await
                .status,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn the_expired_grant_renews_before_an_early_grant_for_either_audience() {
        for (expired, early) in [(CASEWORK, PERSON), (PERSON, CASEWORK)] {
            let harness = Harness::with_document(&crate::config::tests::paired_document());
            let cookie = harness.sign_in("staff");
            harness.set_lifetime(&cookie, expired, Duration::from_secs(5));
            harness.set_lifetime(&cookie, early, Duration::from_secs(60));
            harness.clock.advance(Duration::from_secs(40));
            let reply = harness.paired_get(&cookie).await;
            assert_eq!(reply.status, StatusCode::OK);
            assert!(reply.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
            assert_eq!(harness.issuer.refresh_resources(), [expired, early]);
        }
    }

    fn spawn_pair(harness: &Harness, cookie: &str) -> tokio::task::JoinHandle<Response> {
        let router = harness.router.clone();
        let request = Request::builder()
            .uri("/check/api/casework/v1/review-tasks")
            .header("cookie", harness.cookie_header(cookie))
            .header(SOURCE_PROFILE_HEADER, "source-reader")
            .body(Body::empty())
            .expect("request");
        tokio::spawn(async move { router.oneshot(request).await.expect("response") })
    }

    async fn wait_for_refreshes(issuer: &FakeIssuer, count: usize) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while issuer.refresh_resources().len() < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the fixture reached the renewal gate");
    }

    #[tokio::test]
    async fn concurrent_paired_checks_share_one_refresh_per_expired_audience() {
        let harness = Harness::with_document(&crate::config::tests::paired_document());
        let cookie = harness.sign_in("staff");
        harness.clock.advance(Duration::from_secs(301));
        harness.issuer.close_gate();
        let requests: Vec<_> = (0..5).map(|_| spawn_pair(&harness, &cookie)).collect();
        wait_for_refreshes(&harness.issuer, 1).await;
        harness.issuer.open_gate();
        for request in requests {
            let reply = reply_of(request).await;
            assert_eq!(reply.status, StatusCode::OK);
            assert_eq!(
                reply.authorization(),
                Some(harness.bearer(&cookie, CASEWORK))
            );
            assert_eq!(
                reply.headers.get(SOURCE_AUTHORIZATION_HEADER),
                Some(&harness.bearer(&cookie, PERSON))
            );
        }
        assert_eq!(harness.issuer.refresh_resources(), [CASEWORK, PERSON]);
    }

    #[tokio::test]
    async fn expiry_during_the_second_refresh_is_rechecked_before_any_bearer_is_returned() {
        for session_ends in [false, true] {
            let harness = Harness::with_document(&crate::config::tests::paired_document());
            let cookie = harness.sign_in("staff");
            let old_source = harness
                .store
                .refresh_token(&cookie, PERSON)
                .expect("source grant");
            harness.clock.advance(Duration::from_secs(301));
            harness.issuer.close_gate_for(PERSON);
            let request = spawn_pair(&harness, &cookie);
            wait_for_refreshes(&harness.issuer, 2).await;
            let seconds = if session_ends {
                harness.config.session.absolute_lifetime_seconds.get()
            } else {
                301
            };
            harness.clock.advance(Duration::from_secs(seconds));
            harness.issuer.open_gate();
            let reply = reply_of(request).await;
            let (status, code) = if session_ends {
                (StatusCode::UNAUTHORIZED, "session.expired")
            } else {
                (StatusCode::SERVICE_UNAVAILABLE, "session.unavailable")
            };
            assert_problem(&reply, status, code);
            assert!(!reply.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
            if session_ends {
                tokio::time::timeout(Duration::from_secs(2), async {
                    while !harness.issuer.family_revoked(&old_source) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("the source family was revoked");
            } else {
                assert_eq!(harness.paired_get(&cookie).await.status, StatusCode::OK);
            }
        }
    }

    #[tokio::test]
    async fn a_check_deadline_leaves_the_in_flight_rotation_to_finish() {
        let harness = Harness::with_document(&crate::config::tests::paired_document());
        let cookie = harness.sign_in("staff");
        harness.clock.advance(Duration::from_secs(301));
        let previous = harness.bearer(&cookie, CASEWORK);
        harness.issuer.close_gate_for(CASEWORK);
        let request = spawn_pair(&harness, &cookie);
        wait_for_refreshes(&harness.issuer, 1).await;
        let reply = tokio::time::timeout(Duration::from_secs(4), reply_of(request))
            .await
            .expect("check answered within its budget");
        assert_problem(
            &reply,
            StatusCode::SERVICE_UNAVAILABLE,
            "session.unavailable",
        );
        assert!(!reply.headers.contains_key(SOURCE_AUTHORIZATION_HEADER));
        assert_eq!(harness.issuer.refresh_resources(), [CASEWORK]);
        harness.issuer.open_gate();
        let later = harness.paired_get(&cookie).await;
        assert_eq!(later.status, StatusCode::OK);
        assert!(later.authorization().is_some_and(|token| token != previous));
        assert_eq!(harness.issuer.refresh_resources(), [CASEWORK, PERSON]);
        harness.clock.advance(Duration::from_secs(301));
        assert_eq!(harness.paired_get(&cookie).await.status, StatusCode::OK);
        assert_eq!(
            harness.issuer.refresh_resources(),
            [CASEWORK, PERSON, CASEWORK, PERSON]
        );
    }

    #[tokio::test]
    async fn an_optional_second_refresh_is_skipped_if_its_attempt_does_not_fit() {
        let text = crate::config::tests::paired_document()
            .replace("issuer:\n", "issuer:\n  attemptTimeoutMilliseconds: 2980\n");
        let harness = Harness::with_document(&text);
        let cookie = harness.sign_in("staff");
        harness.set_lifetime(&cookie, PERSON, Duration::from_secs(5));
        harness.set_lifetime(&cookie, CASEWORK, Duration::from_secs(60));
        harness.clock.advance(Duration::from_secs(40));
        let original = harness.bearer(&cookie, CASEWORK);
        harness.issuer.close_gate_for(PERSON);
        let request = spawn_pair(&harness, &cookie);
        wait_for_refreshes(&harness.issuer, 1).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        harness.issuer.open_gate();
        let reply = reply_of(request).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.authorization(), Some(original));
        assert_eq!(harness.issuer.refresh_resources(), [PERSON]);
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
        assert!(harness.store.live(&cookie).is_none());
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
        let _ = store.insert("c", session).expect("room");
        assert!(store
            .access("c", PERSON)
            .expect("access")
            .retry_after
            .is_none());
        for seconds in [5, 10, 20, 40, 60, 60, 60] {
            store.note_unavailable("c");
            let retry_after = store.access("c", PERSON).expect("access").retry_after;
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
        store.apply_renewed("c", PERSON, renewed).expect("stored");
        assert!(store
            .access("c", PERSON)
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
            .refresh_token(&absolute, PERSON)
            .expect("refresh");
        let idle_token = harness.store.refresh_token(&idle, PERSON).expect("refresh");
        // One session is used once and then left idle. The other keeps being
        // used until its absolute deadline.
        let idle_lifetime = harness.config.session.idle_lifetime_seconds();
        harness.clock.advance(Duration::from_secs(1000));
        assert!(harness.store.live(&absolute).is_some());
        harness
            .clock
            .advance(Duration::from_secs(idle_lifetime - 1000));
        assert!(harness.store.live(&idle).is_none(), "idle for its lifetime");
        until_revoked(&harness, 1).await;
        assert!(harness.issuer.family_revoked(&idle_token));
        assert!(!harness.issuer.family_revoked(&absolute_token));
        while harness.store.live(&absolute).is_some() {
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
            .refresh_token(&cookie, PERSON)
            .expect("refresh");
        let casework = harness
            .store
            .refresh_token(&cookie, CASEWORK)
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
    fn captured_logs() -> String {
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

    #[tokio::test]
    async fn no_log_line_carries_a_cookie_a_token_or_a_path() {
        captured_logs();
        let harness = Harness::new();
        let cookie = harness.sign_in("staff");
        let person = harness
            .store
            .refresh_token(&cookie, PERSON)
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
            .refresh_token(&cookie, PERSON)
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
        assert!(harness.store.remove(&cookie).is_some());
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
        let live = harness.store.live(&cookie).expect("live");
        harness.store.remove(&cookie);
        let module = &harness.config.modules[0];
        let decision = checker
            .module_call(
                module,
                &cookie,
                &live,
                &HeaderMap::new(),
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
            .refresh_token(&cookie, PERSON)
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
            .refresh_token(&cookie, PERSON)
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
            .refresh_token(&cookie, PERSON)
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
            .refresh_token(&cookie, PERSON)
            .expect("refresh");
        harness
            .issuer
            .revoke("citizen", &refresh)
            .await
            .expect("revoked");
        harness.clock.advance(Duration::from_secs(250));
        let reply = harness.get(&cookie, "/check/api/registry/records").await;
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
        assert!(harness.store.live(&cookie).is_none());
        let page = harness.get(&cookie, "/check/apply/form").await;
        assert_eq!(page.status, StatusCode::FOUND);
    }

    #[tokio::test]
    async fn a_reused_refresh_token_ends_the_session() {
        let harness = Harness::new();
        let cookie = harness.sign_in("citizen");
        let refresh = harness
            .store
            .refresh_token(&cookie, PERSON)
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
        assert!(harness.store.live(&cookie).is_none());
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
        assert!(harness.store.live(&cookie).is_some(), "the session is kept");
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
        assert!(harness.store.live(&cookie).is_none());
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

    #[tokio::test]
    async fn the_public_router_helper_tells_a_check_route_from_none() {
        assert!(testing::answers_404_for_check(Router::new()).await);
        let harness = Harness::new();
        assert!(!testing::answers_404_for_check(harness.router.clone()).await);
    }
}
