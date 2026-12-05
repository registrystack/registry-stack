// SPDX-License-Identifier: Apache-2.0

//! The sender: the service sends a reviewer's Casework call itself, with the
//! Casework bearer and the source pair, on the closed set of calls that need the
//! pair. No check response ever carries the source bearer.
//!
//! The gateway routes the shapes of [`shapes::SHAPES`] under the Casework
//! module's prefix to the sender listener, and nothing else. The sender is the
//! only decider: it matches the shape again and handles one request in this
//! order, reading no body byte before the session and a send slot are held:
//!
//! 1. the path and method match one shape of the source-pair module;
//! 2. the browser sends no credential, one value of each header the sender
//!    reads, no encoded body, well-formed headers to copy, and a body its
//!    headers announce as the shape takes it;
//! 3. the call comes from the service's own page;
//! 4. the query holds only the shape's names;
//! 5. the cookie names a live session of an admitted kind;
//! 6. a slot for that session and a global slot, each at once or busy, so
//!    no wait below holds more of the shared capacity than its session's cap;
//! 7. the session holds both audiences, renewed when due through the check's
//!    own renewal;
//! 8. the body, read whole within its bound;
//! 9. the session read again, as in step 7, and the request built from
//!    scratch with the pair it holds now and sent to the one peer;
//! 10. the answer, passed on only when it meets the answer rules.
//!
//! One deadline, from the moment the request arrives, bounds every step.

mod browser;
mod peer;
pub(crate) mod shapes;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Router;
use registry_platform_httputil::PeerPolicy;
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use self::peer::{Outgoing, Pair, Peer};
use self::shapes::Shape;
use crate::check::{clean_path, session_cookie, Checker, Freshness};
use crate::config::{ModuleConfig, Route, RuntimeConfig, SourcePairConfig, SESSION_COOKIE};
use crate::grants::Grants;
use crate::store::{Access, CheckedAccess, Live, SessionKey};
use crate::wire::{problem, ProblemKind};

/// The policy every sender answer carries: nothing in it runs or loads.
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; frame-ancestors 'none'";

/// Why the sender could not be built. The text names no value.
#[derive(Debug, thiserror::Error)]
#[error("the source-pair sender could not be configured: {0}")]
pub struct SenderError(&'static str);

/// What the sender has done since it started.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SenderCounts {
    /// Calls sent to the peer whose answer reached the browser.
    pub sent: u64,
    /// Calls the sender refused before sending: shape, browser rules, query,
    /// body, session.
    pub refused: u64,
    /// Calls refused because no send slot was free.
    pub busy: u64,
    /// Calls whose body did not arrive by the deadline.
    pub request_timeouts: u64,
    /// Calls the peer could not answer usably.
    pub peer_failures: u64,
    /// Calls the peer did not answer by the deadline.
    pub peer_timeouts: u64,
    /// Peer answers refused because they carried a token.
    pub token_echoes: u64,
}

#[derive(Default)]
struct Counts {
    sent: AtomicU64,
    refused: AtomicU64,
    busy: AtomicU64,
    request_timeouts: AtomicU64,
    peer_failures: AtomicU64,
    peer_timeouts: AtomicU64,
    token_echoes: AtomicU64,
}

/// Why the sender answered with its own problem instead of the peer's
/// answer. Each reason is fixed text, the only thing a log line says about it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Failure {
    /// 403 `session.refused`.
    Refused(&'static str),
    /// 400 `session.refused`.
    Malformed(&'static str),
    /// 413 `session.refused`.
    TooLarge,
    /// 415 `session.refused`.
    NotJson,
    /// 401 `session.expired`.
    Expired,
    /// 503 `session.unavailable`.
    Unavailable,
    /// 503 `session.busy`.
    Busy,
    /// 408 `session.request-timeout`.
    RequestTimeout,
    /// 502 `session.upstream-unavailable`.
    PeerFailed(&'static str),
    /// 502 `session.upstream-unavailable`: the answer carried a token.
    Echo,
    /// 504 `session.upstream-timeout`.
    PeerTimeout,
}

impl Failure {
    fn reason(self) -> &'static str {
        match self {
            Self::Refused(reason) | Self::Malformed(reason) | Self::PeerFailed(reason) => reason,
            Self::TooLarge => "too-large",
            Self::NotJson => "content-type",
            Self::Expired => "expired",
            Self::Unavailable => "unavailable",
            Self::Busy => "busy",
            Self::RequestTimeout => "request-timeout",
            Self::Echo => "token-echo",
            Self::PeerTimeout => "peer-timeout",
        }
    }

    fn response(self) -> Response {
        let (kind, status) = match self {
            Self::Refused(_) => (ProblemKind::Refused, StatusCode::FORBIDDEN),
            Self::Malformed(_) => (ProblemKind::Refused, StatusCode::BAD_REQUEST),
            Self::TooLarge => (ProblemKind::Refused, StatusCode::PAYLOAD_TOO_LARGE),
            Self::NotJson => (ProblemKind::Refused, StatusCode::UNSUPPORTED_MEDIA_TYPE),
            Self::Expired => (ProblemKind::Expired, StatusCode::UNAUTHORIZED),
            Self::Unavailable => (ProblemKind::Unavailable, StatusCode::SERVICE_UNAVAILABLE),
            Self::Busy => (ProblemKind::Busy, StatusCode::SERVICE_UNAVAILABLE),
            Self::RequestTimeout => (ProblemKind::RequestTimeout, StatusCode::REQUEST_TIMEOUT),
            Self::PeerFailed(_) | Self::Echo => {
                (ProblemKind::UpstreamUnavailable, StatusCode::BAD_GATEWAY)
            }
            Self::PeerTimeout => (ProblemKind::UpstreamTimeout, StatusCode::GATEWAY_TIMEOUT),
        };
        problem(kind, status)
    }

    fn count(self, counts: &Counts) {
        let counter = match self {
            Self::Busy => &counts.busy,
            Self::RequestTimeout => &counts.request_timeouts,
            Self::PeerFailed(_) => &counts.peer_failures,
            Self::Echo => &counts.token_echoes,
            Self::PeerTimeout => &counts.peer_timeouts,
            _ => &counts.refused,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// A request the sender may send: the source-pair module, its block, the
/// shape, and the path below the module's prefix.
pub(crate) struct SenderCall<'a> {
    module: &'a ModuleConfig,
    pair: &'a SourcePairConfig,
    shape: &'static Shape,
    relative: &'a str,
}

/// The sender call a request of `method` to `path` (no query) is, if any:
/// a clean path under the source-pair module's prefix, by the check's own
/// longest-prefix rule, whose method and remaining path match one shape.
pub(crate) fn sender_call<'a>(
    config: &'a RuntimeConfig,
    method: &str,
    path: &'a str,
) -> Option<SenderCall<'a>> {
    if !clean_path(path) {
        return None;
    }
    let Some(Route::Module(module)) = config.route(path) else {
        return None;
    };
    let pair = module.source_pair.as_ref()?;
    let relative = &path[module.prefix.trim_end_matches('/').len()..];
    let shape = shapes::matching(method, relative)?;
    Some(SenderCall {
        module,
        pair,
        shape,
        relative,
    })
}

/// Whether a request of `method` to `path` (no query) reaches, on a module
/// with a source pair, an operation the sender sends: a sender call itself, a
/// HEAD to a path the sender reads with GET, or either with the path in a
/// spelling Casework reads as the same operation. Each such operation has one
/// door, the sender's, so the check refuses every other way to it.
pub(crate) fn reaches_a_sender_operation(config: &RuntimeConfig, method: &str, path: &str) -> bool {
    let read = if method == "HEAD" { "GET" } else { method };
    sender_call(config, read, path).is_some()
        || shapes::as_casework_reads(path)
            .is_some_and(|read_path| sender_call(config, read, &read_path).is_some())
}

/// A session that may send, with its pair of tokens.
struct Granted {
    kind: String,
    pair: Pair,
}

/// The send slots of each session with a send in flight.
struct SessionSlots {
    cap: usize,
    sessions: Mutex<HashMap<[u8; 32], Arc<Semaphore>>>,
}

/// One send slot of one session, given back when the send ends. The last one
/// out removes the session's entry.
struct SessionSlot {
    slots: Arc<SessionSlots>,
    key: [u8; 32],
    semaphore: Option<Arc<Semaphore>>,
    permit: Option<OwnedSemaphorePermit>,
}

impl SessionSlots {
    /// A slot of session `key`, refused at once when none is free: a send
    /// that waited would stay an active request at the gateway, where it
    /// counts against the sender cluster every session shares.
    fn take(self: &Arc<Self>, key: [u8; 32]) -> Result<SessionSlot, Failure> {
        let semaphore = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(key)
            .or_insert_with(|| Arc::new(Semaphore::new(self.cap)))
            .clone();
        let mut slot = SessionSlot {
            slots: self.clone(),
            key,
            semaphore: Some(semaphore.clone()),
            permit: None,
        };
        let permit = semaphore.try_acquire_owned().map_err(|_| Failure::Busy)?;
        slot.permit = Some(permit);
        Ok(slot)
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        drop(self.permit.take());
        drop(self.semaphore.take());
        let mut sessions = self
            .slots
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Only the map holds the semaphore when no send of this session is in
        // flight.
        if sessions
            .get(&self.key)
            .is_some_and(|semaphore| Arc::strong_count(semaphore) == 1)
        {
            sessions.remove(&self.key);
        }
    }
}

struct Inner<G: Grants> {
    config: Arc<RuntimeConfig>,
    checker: Checker<G>,
    peer: Peer,
    deadline: Duration,
    request_bytes: usize,
    global: Arc<Semaphore>,
    sessions: Arc<SessionSlots>,
    counts: Counts,
}

/// Sends the source-pair calls of the Casework module.
pub struct Sender<G: Grants> {
    inner: Arc<Inner<G>>,
}

impl<G: Grants> Clone for Sender<G> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<G: Grants> Sender<G> {
    /// The sender for the file's source pair, or `None` when it has none.
    /// `checker` is the check's own, so both share one renewal. `ca_bundle`
    /// is the PEM `caBundleRef` names, required for an https peer.
    ///
    /// # Errors
    ///
    /// [`SenderError`] when the peer's client cannot be built.
    pub fn new(
        config: Arc<RuntimeConfig>,
        checker: Checker<G>,
        peer_policy: PeerPolicy,
        ca_bundle: Option<&[u8]>,
    ) -> Result<Option<Self>, SenderError> {
        let Some((_, pair)) = config.source_pair() else {
            return Ok(None);
        };
        let deadline = Duration::from_secs(pair.deadline_seconds.get());
        let peer = Peer::new(pair, peer_policy, ca_bundle, deadline)?;
        let count = |value: u32| usize::try_from(value).expect("a send cap fits usize");
        let request_bytes = count(pair.maximum_request_bytes.get());
        let global = Arc::new(Semaphore::new(count(pair.maximum_concurrent_sends.get())));
        let sessions = Arc::new(SessionSlots {
            cap: count(pair.maximum_concurrent_sends_per_session.get()),
            sessions: Mutex::new(HashMap::new()),
        });
        Ok(Some(Self {
            inner: Arc::new(Inner {
                config,
                checker,
                peer,
                deadline,
                request_bytes,
                global,
                sessions,
                counts: Counts::default(),
            }),
        }))
    }

    /// Bound each send by `deadline` instead of the file's. Only call this
    /// before the sender is cloned.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_deadline(mut self, deadline: Duration) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("a sender is configured before it is cloned")
            .deadline = deadline;
        self
    }

    /// What the sender has done since it started.
    #[must_use]
    pub fn counts(&self) -> SenderCounts {
        let counts = &self.inner.counts;
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        SenderCounts {
            sent: load(&counts.sent),
            refused: load(&counts.refused),
            busy: load(&counts.busy),
            request_timeouts: load(&counts.request_timeouts),
            peer_failures: load(&counts.peer_failures),
            peer_timeouts: load(&counts.peer_timeouts),
            token_echoes: load(&counts.token_echoes),
        }
    }

    /// Handle one request the gateway sent to the sender listener.
    async fn handle(&self, request: Request) -> Response {
        let started = Instant::now();
        let deadline = started + self.inner.deadline;
        let (parts, body) = request.into_parts();
        let config = &self.inner.config;
        let call = sender_call(config, parts.method.as_str(), parts.uri.path());
        let outcome = match &call {
            Some(call) => self.send(call, &parts, body, deadline).await,
            None => Err(Failure::Refused("shape")),
        };
        let module = call.as_ref().map_or("none", |call| call.module.id.as_str());
        let operation = call.as_ref().map_or("none", |call| call.shape.operation);
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut response = match outcome {
            Ok(response) => {
                self.inner.counts.sent.fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    outcome = "sent",
                    module,
                    operation,
                    status = status_class(response.status()),
                    duration_ms,
                    "session sender"
                );
                response
            }
            Err(failure) => {
                failure.count(&self.inner.counts);
                tracing::info!(
                    outcome = failure.reason(),
                    module,
                    operation,
                    duration_ms,
                    "session sender"
                );
                failure.response()
            }
        };
        seal(response.headers_mut());
        response
    }

    /// Steps 2 to 9 for a request that matched a shape.
    async fn send(
        &self,
        call: &SenderCall<'_>,
        parts: &Parts,
        body: Body,
        deadline: Instant,
    ) -> Result<Response, Failure> {
        let inner = &self.inner;
        let shape = call.shape;
        let headers = &parts.headers;
        browser::no_credentials(headers)?;
        browser::single_values(headers)?;
        let copied = browser::copied_headers(shape, headers)?;
        browser::body_headers(shape, headers, &body, inner.request_bytes)?;
        browser::page_rules(headers, shape.method, &inner.config.origin())?;
        let query = browser::query(shape, parts.uri.query())?;
        let key = self.admitted(call, headers)?;
        let _slots = self.slots(key)?;
        // A wait below that ends past the deadline answers as out of time,
        // whatever else it found, and the next step does not start: nothing
        // has been sent.
        let in_time = |failure| {
            if Instant::now() >= deadline {
                Failure::RequestTimeout
            } else {
                failure
            }
        };
        let still_in_time = || {
            if Instant::now() >= deadline {
                Err(Failure::RequestTimeout)
            } else {
                Ok(())
            }
        };
        // Renew a token now due, and refuse a session without both grants,
        // before any body byte is read.
        self.session(call, headers, deadline)
            .await
            .map_err(in_time)?;
        still_in_time()?;
        let body = if shape.json_body {
            let content_type = headers
                .get(header::CONTENT_TYPE)
                .cloned()
                .ok_or(Failure::NotJson)?;
            let bytes = browser::read_body(body, inner.request_bytes, deadline)
                .await
                .map_err(in_time)?;
            Some((content_type, bytes))
        } else {
            None
        };
        // The wait for the body may outlast the session or its tokens: read
        // the session again, renewing a token now due, and send the pair it
        // holds at this moment.
        still_in_time()?;
        let granted = self
            .session(call, headers, deadline)
            .await
            .map_err(in_time)?;
        let profile = call
            .pair
            .source_profile(&granted.kind)
            .ok_or(Failure::Refused("profile"))?;
        let outgoing = Outgoing {
            method: shape.method,
            relative: call.relative,
            query,
            profile: profile.as_str(),
            copied,
            body,
        };
        inner.peer.send(outgoing, &granted.pair, deadline).await
    }

    /// A live session of a kind the module admits, holding both audiences of
    /// the pair, each renewed through the check's renewal when due. Reading the
    /// session counts as using it, as a check does.
    async fn session(
        &self,
        call: &SenderCall<'_>,
        headers: &HeaderMap,
        deadline: Instant,
    ) -> Result<Granted, Failure> {
        let inner = &self.inner;
        let store = inner.checker.store();
        let key = session_cookie(headers, SESSION_COOKIE)
            .map(SessionKey::of_cookie)
            .ok_or(Failure::Expired)?;
        let live = store.live(&key).ok_or(Failure::Expired)?;
        if !call.module.admits(&live.kind) {
            return Err(Failure::Refused("kind"));
        }
        let audiences = [
            inner
                .config
                .module_audience(call.module)
                .ok_or(Failure::Refused("audience"))?,
            inner
                .config
                .audience_of(&call.pair.source_audience)
                .ok_or(Failure::Refused("audience"))?,
        ];
        let (now, grants) = both(store.checked_access(&key, audiences))?;
        let mut reread = false;
        for (audience, access) in audiences.iter().zip(&grants) {
            match self
                .freshen(&key, &live, audience, access, now, deadline)
                .await
            {
                Freshness::Current => {}
                Freshness::Reread => reread = true,
                Freshness::Failed => return Err(Failure::Unavailable),
            }
        }
        let (now, [casework, source]) = if reread {
            both(store.checked_access(&key, audiences))?
        } else {
            (now, grants)
        };
        if casework.expires_at <= now || source.expires_at <= now {
            return Err(Failure::Unavailable);
        }
        Ok(Granted {
            kind: live.kind,
            pair: Pair::new(casework.token, source.token),
        })
    }

    async fn freshen(
        &self,
        key: &SessionKey,
        live: &Live,
        audience: &str,
        access: &Access,
        now: std::time::Instant,
        deadline: Instant,
    ) -> Freshness {
        self.inner
            .checker
            .freshen(key, live, audience, access, now, deadline)
            .await
    }

    /// The key of the live session the cookie names, when its kind may send
    /// through the module. It names the session's send slots without holding
    /// its cookie.
    fn admitted(&self, call: &SenderCall<'_>, headers: &HeaderMap) -> Result<[u8; 32], Failure> {
        let cookie = session_cookie(headers, SESSION_COOKIE).ok_or(Failure::Expired)?;
        let live = self
            .inner
            .checker
            .store()
            .live(&SessionKey::of_cookie(cookie))
            .ok_or(Failure::Expired)?;
        if !call.module.admits(&live.kind) {
            return Err(Failure::Refused("kind"));
        }
        Ok(Sha256::digest(cookie.as_bytes()).into())
    }

    /// A slot of session `key`, then a global slot, each refused at once when
    /// none is free.
    fn slots(&self, key: [u8; 32]) -> Result<(SessionSlot, OwnedSemaphorePermit), Failure> {
        let inner = &self.inner;
        let session = inner.sessions.take(key)?;
        let global = inner
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| Failure::Busy)?;
        Ok((session, global))
    }
}

/// Both grants of the pair at one instant, or the answer for a session that is
/// gone or lacks one.
fn both(checked: CheckedAccess<2>) -> Result<(std::time::Instant, [Access; 2]), Failure> {
    match checked {
        CheckedAccess::Present { now, grants } => Ok((now, grants)),
        CheckedAccess::Gone => Err(Failure::Expired),
        CheckedAccess::Missing => Err(Failure::Refused("audience")),
    }
}

/// The headers every sender answer carries, its own problems and the peer's
/// answers alike: not stored, not sniffed, nothing in it runs, and no cookie.
fn seal(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    headers.remove(header::SET_COOKIE);
}

fn status_class(status: StatusCode) -> &'static str {
    match status.as_u16() {
        200..=299 => "2xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

/// The router for the sender listener. Every request goes to the sender,
/// which refuses whatever is not one of its shapes.
pub fn sender_router<G: Grants>(sender: Sender<G>) -> Router {
    Router::new().fallback(send::<G>).with_state(sender)
}

async fn send<G: Grants>(State(sender): State<Sender<G>>, request: Request) -> Response {
    sender.handle(request).await
}
