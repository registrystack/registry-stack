// SPDX-License-Identifier: Apache-2.0

//! The sender against a fake Casework on loopback that records each request
//! and answers what the test scripts.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Router;
use http_body::Frame;
use registry_platform_httputil::PeerPolicy;
use serde_json::{Map, Value};
use tower::ServiceExt;

use super::shapes::SHAPES;
use super::*;
use crate::check::{check_router, tests::captured_logs, Checker};
use crate::clock::{Clock, ManualClock};
use crate::config::{RuntimeConfig, SESSION_COOKIE};
use crate::grants::fake::FakeIssuer;
use crate::store::{random_token, AudienceGrant, Session, Store};
use crate::wire::{ANSWER_MARKER_HEADER, SOURCE_AUTHORIZATION_HEADER, SOURCE_PROFILE_HEADER};

const PERSON: &str = "https://api.example/person";
const CASEWORK: &str = "https://casework.example/api";
const ORIGIN: &str = "https://app.example";
const PREFIX: &str = "/api/casework";
const TASK: &str = "00000000-0000-4000-8000-000000000001";
const PEER_BASE: &str = "/casework-api";
const CSP: &str = "default-src 'none'; frame-ancestors 'none'";

/// The peer lines of the paired test document.
const PAIRED_PEER: &str =
    "      peer: https://casework.internal:8543/\n      caBundleRef: secret:file/casework-ca.pem\n";

// ---------------------------------------------------------------------------
// A fake Casework.

/// One request the fake received.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    target: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Seen {
    fn values(&self, name: &str) -> Vec<String> {
        self.headers
            .get_all(name)
            .iter()
            .map(|value| value.to_str().expect("ascii").to_owned())
            .collect()
    }
}

/// What the fake answers.
#[derive(Clone)]
struct Answer {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// How long the fake waits before it answers.
    delay: Duration,
    /// Send the first byte of the body, then nothing more.
    trickle: bool,
}

impl Default for Answer {
    fn default() -> Self {
        Self {
            status: StatusCode::OK,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: br#"{"items":[]}"#.to_vec(),
            delay: Duration::ZERO,
            trickle: false,
        }
    }
}

#[derive(Clone)]
struct FakeCasework {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    answer: Arc<Mutex<Answer>>,
    /// While true, every request waits after it is recorded.
    hold: Arc<tokio::sync::watch::Sender<bool>>,
}

impl FakeCasework {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the fake Casework");
        let (hold, _) = tokio::sync::watch::channel(false);
        let fake = Self {
            address: listener.local_addr().expect("address"),
            seen: Arc::new(Mutex::new(Vec::new())),
            answer: Arc::new(Mutex::new(Answer::default())),
            hold: Arc::new(hold),
        };
        let router = Router::new()
            .fallback(fake_casework)
            .with_state(fake.clone());
        tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("the fake Casework serves");
        });
        fake
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("seen").clone()
    }

    fn arrived(&self) -> usize {
        self.seen.lock().expect("seen").len()
    }

    fn answer(&self, answer: Answer) {
        *self.answer.lock().expect("answer") = answer;
    }

    fn hold(&self) {
        self.hold.send_replace(true);
    }

    fn release(&self) {
        self.hold.send_replace(false);
    }

    async fn until_arrived(&self, count: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.arrived() < count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the requests reached the fake Casework");
    }
}

async fn fake_casework(State(fake): State<FakeCasework>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 8 * 1024 * 1024)
        .await
        .expect("the fake reads the body");
    fake.seen.lock().expect("seen").push(Seen {
        method: parts.method.as_str().to_owned(),
        target: parts
            .uri
            .path_and_query()
            .map_or_else(String::new, ToString::to_string),
        headers: parts.headers,
        body: body.to_vec(),
    });
    let mut held = fake.hold.subscribe();
    let _ = held.wait_for(|hold| !*hold).await;
    let answer = fake.answer.lock().expect("answer").clone();
    tokio::time::sleep(answer.delay).await;
    let body = if answer.trickle {
        Body::new(Trickle(Some(Bytes::from(answer.body[..1].to_vec()))))
    } else {
        Body::from(answer.body)
    };
    let mut response = Response::new(body);
    *response.status_mut() = answer.status;
    for (name, value) in answer.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).expect("name"),
            header::HeaderValue::from_str(&value).expect("value"),
        );
    }
    response
}

/// A body that sends what it holds, then never ends.
struct Trickle(Option<Bytes>);

impl http_body::Body for Trickle {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.0.take() {
            Some(bytes) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            None => Poll::Pending,
        }
    }
}

/// A request body that never sends a byte.
fn stalled() -> Body {
    Body::new(Trickle(None))
}

/// A body ready at once that counts how often the sender polls it.
struct Watched(Arc<AtomicUsize>, Option<Bytes>);

impl http_body::Body for Watched {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(self.1.take().map(|bytes| Ok(Frame::data(bytes))))
    }
}

/// A body that sends what its sender gives it, then ends.
struct Gated(Option<tokio::sync::oneshot::Receiver<Bytes>>);

impl http_body::Body for Gated {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let Some(receiver) = self.0.as_mut() else {
            return Poll::Ready(None);
        };
        match Pin::new(receiver).poll(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(bytes) => {
                self.0 = None;
                Poll::Ready(bytes.ok().map(|bytes| Ok(Frame::data(bytes))))
            }
        }
    }
}

/// A request body that arrives when the test sends it.
fn gated() -> (tokio::sync::oneshot::Sender<Bytes>, Body) {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    (sender, Body::new(Gated(Some(receiver))))
}

// ---------------------------------------------------------------------------
// The harness.

#[derive(Debug)]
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
}

async fn reply(response: Response) -> Reply {
    let (parts, body) = response.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: axum::body::to_bytes(body, 8 * 1024 * 1024)
            .await
            .expect("body")
            .to_vec(),
    }
}

/// The headers every sender answer carries.
fn assert_sender_headers(reply: &Reply) {
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(reply.header("content-security-policy"), Some(CSP));
    assert!(reply.headers.get("set-cookie").is_none());
}

/// A marked session problem with `status` and `code`.
fn assert_problem(reply: &Reply, status: StatusCode, code: &str) {
    assert_eq!(
        reply.status,
        status,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(reply.header(ANSWER_MARKER_HEADER), Some("1"));
    assert_eq!(reply.json()["code"], code);
    assert_sender_headers(reply);
}

fn assert_sent(reply: &Reply) {
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert!(reply.headers.get(ANSWER_MARKER_HEADER).is_none());
    assert_sender_headers(reply);
}

/// One request to the sender, with the headers a same-origin page sends.
struct Call {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Body,
}

impl Call {
    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.headers.retain(|(header, _)| header != name);
        self
    }

    fn replace(self, name: &str, value: &str) -> Self {
        self.without(name).header(name, value)
    }

    fn body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }
}

/// The shape path with every identifier filled in.
fn concrete(path: &str) -> String {
    path.replace("{taskId}", TASK).replace("{requestId}", TASK)
}

struct Options {
    edit: Box<dyn Fn(String) -> String>,
    peer: Option<String>,
    peer_policy: PeerPolicy,
    ca_bundle: Option<Vec<u8>>,
    deadline: Duration,
    refresh_limit: Option<usize>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            edit: Box::new(|text| text),
            peer: None,
            peer_policy: PeerPolicy::RefuseDevelopmentPeer,
            ca_bundle: None,
            deadline: Duration::from_secs(5),
            refresh_limit: None,
        }
    }
}

struct Harness {
    clock: Arc<ManualClock>,
    issuer: Arc<FakeIssuer>,
    store: Arc<Store>,
    config: Arc<RuntimeConfig>,
    sender: Sender<Arc<FakeIssuer>>,
    router: Router,
    check: Router,
    casework: FakeCasework,
}

/// The paired test document with its peer at `peer`, over controlled
/// loopback.
fn document_with_peer(peer: &str) -> String {
    crate::config::source_pair_tests::paired().replace(
        PAIRED_PEER,
        &format!("      peer: {peer}\n      peerTransport: controlled-loopback\n"),
    )
}

impl Harness {
    async fn new() -> Self {
        Self::with(Options::default()).await
    }

    async fn with(options: Options) -> Self {
        let casework = FakeCasework::start().await;
        let text = match &options.peer {
            Some(peer) => (options.edit)(crate::config::source_pair_tests::paired().replace(
                "      peer: https://casework.internal:8543/\n",
                &format!("      peer: {peer}\n"),
            )),
            None => (options.edit)(document_with_peer(&format!(
                "http://{}{PEER_BASE}/",
                casework.address
            ))),
        };
        let config =
            Arc::new(crate::config::tests::load(&text).unwrap_or_else(|error| panic!("{error}")));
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
        if let Some(limit) = options.refresh_limit {
            checker = checker.with_refresh_limit(limit);
        }
        let sender = Sender::new(
            config.clone(),
            checker.clone(),
            options.peer_policy,
            options.ca_bundle.as_deref(),
        )
        .expect("the sender builds")
        .expect("the file has a source pair")
        .with_deadline(options.deadline);
        Self {
            clock,
            issuer,
            store,
            config,
            router: sender_router(sender.clone()),
            check: check_router(checker),
            sender,
            casework,
        }
    }

    fn sign_in(&self, kind: &str) -> String {
        let audiences = self.config.audience_set(kind);
        self.sign_in_for(kind, &audiences)
    }

    /// A session of `kind` holding tokens for `audiences` only.
    fn sign_in_for(&self, kind: &str, audiences: &[&str]) -> String {
        let cookie = random_token().expect("random");
        let grants = audiences
            .iter()
            .map(|audience| {
                let (access_token, expires_at, refresh) = self.issuer.sign_in(audience);
                AudienceGrant {
                    audience: (*audience).to_owned(),
                    access_token,
                    expires_at,
                    issued_at: self.clock.now(),
                    refresh_token: Some(refresh),
                }
            })
            .collect();
        let session = Session::new(
            kind.to_owned(),
            "https://id.example".to_owned(),
            format!("subject-{cookie}"),
            Map::new(),
            grants,
            self.clock.now()
                + Duration::from_secs(self.config.session.absolute_lifetime_seconds.get()),
        );
        let _ = self
            .store
            .insert(&SessionKey::of_cookie(&cookie), session)
            .expect("room");
        cookie
    }

    /// The `Authorization` value the session holds for `audience`.
    fn bearer(&self, cookie: &str, audience: &str) -> String {
        self.store
            .access(&SessionKey::of_cookie(cookie), audience)
            .expect("a token")
            .token
            .authorization_header_value()
            .to_str()
            .expect("ascii")
            .to_owned()
    }

    /// The token text the session holds for `audience`.
    fn token(&self, cookie: &str, audience: &str) -> String {
        self.bearer(cookie, audience)
            .strip_prefix("Bearer ")
            .expect("a bearer value")
            .to_owned()
    }

    /// A same-origin page call of `method` to `relative` below the Casework
    /// module's prefix, with a JSON body when the shape takes one.
    fn call(&self, cookie: Option<&str>, method: &str, relative: &str) -> Call {
        let mut headers = vec![
            ("registry-client".to_owned(), "page".to_owned()),
            ("sec-fetch-site".to_owned(), "same-origin".to_owned()),
        ];
        if method != "GET" {
            headers.push(("origin".to_owned(), ORIGIN.to_owned()));
        }
        if let Some(cookie) = cookie {
            headers.push(("cookie".to_owned(), format!("{SESSION_COOKIE}={cookie}")));
        }
        let path = relative.split_once('?').map_or(relative, |(path, _)| path);
        let json = SHAPES
            .iter()
            .any(|shape| shape.method == method && concrete(shape.path) == path && shape.json_body);
        let body = if json {
            headers.push(("content-type".to_owned(), "application/json".to_owned()));
            Body::from(r#"{"note":"x"}"#)
        } else {
            Body::empty()
        };
        Call {
            method: method.to_owned(),
            target: format!("{PREFIX}{relative}"),
            headers,
            body,
        }
    }

    fn get(&self, cookie: &str, relative: &str) -> Call {
        self.call(Some(cookie), "GET", relative)
    }

    async fn run(&self, call: Call) -> Reply {
        reply(self.respond(call).await).await
    }

    async fn respond(&self, call: Call) -> Response {
        let request = request_of(call);
        self.router
            .clone()
            .oneshot(request)
            .await
            .expect("response")
    }

    fn spawn(&self, call: Call) -> tokio::task::JoinHandle<Reply> {
        let router = self.router.clone();
        let request = request_of(call);
        tokio::spawn(async move { reply(router.oneshot(request).await.expect("response")).await })
    }

    async fn check(&self, method: &str, target: &str, headers: &[(&str, &str)]) -> Reply {
        let mut request = axum::http::Request::builder().method(method).uri(target);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        reply(
            self.check
                .clone()
                .oneshot(request.body(Body::empty()).expect("request"))
                .await
                .expect("response"),
        )
        .await
    }
}

fn request_of(call: Call) -> axum::http::Request<Body> {
    let mut request = axum::http::Request::builder()
        .method(axum::http::Method::from_bytes(call.method.as_bytes()).expect("a method token"))
        .uri(call.target);
    for (name, value) in &call.headers {
        request = request.header(name.as_str(), value.as_str());
    }
    request.body(call.body).expect("request")
}

/// A peer address nothing listens on.
fn closed_peer() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    drop(listener);
    format!("http://{address}/")
}

// ---------------------------------------------------------------------------
// Test 3: the shapes, and condition 7 (g): the pair on every shape.

#[tokio::test]
async fn every_shape_is_sent_with_the_pair_to_its_canonical_path() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let casework = harness.bearer(&cookie, CASEWORK);
    let source = harness.bearer(&cookie, PERSON);
    for shape in SHAPES {
        let path = concrete(shape.path);
        let sent = harness
            .run(harness.call(Some(&cookie), shape.method, &path))
            .await;
        assert_sent(&sent);
        let seen = harness
            .casework
            .seen()
            .pop()
            .expect("the call reached Casework");
        assert_eq!(seen.method, shape.method, "{}", shape.operation);
        assert_eq!(
            seen.target,
            format!("{PEER_BASE}{path}"),
            "{}",
            shape.operation
        );
        assert_eq!(
            seen.values("authorization"),
            std::slice::from_ref(&casework)
        );
        assert_eq!(
            seen.values(SOURCE_AUTHORIZATION_HEADER),
            std::slice::from_ref(&source)
        );
        assert_eq!(seen.values(SOURCE_PROFILE_HEADER), ["proposal-reviewer"]);
        if shape.json_body {
            assert_eq!(seen.body, br#"{"note":"x"}"#, "{}", shape.operation);
        } else {
            assert!(seen.body.is_empty(), "{}", shape.operation);
        }
    }
    assert_eq!(harness.casework.arrived(), SHAPES.len());
    assert_eq!(harness.sender.counts().sent, 25);
}

#[tokio::test]
async fn near_misses_are_refused_before_the_session_is_read() {
    let harness = Harness::new().await;
    let task = format!("/v1/review-tasks/{TASK}");
    let near_misses: Vec<(&str, String)> = vec![
        ("GET", "/v1/review-tasks/".to_owned()),
        ("GET", format!("{task}/")),
        ("GET", format!("{task}/context/extra")),
        ("GET", "/v1/review-requests/history".to_owned()),
        ("GET", format!("/v1/review-requests/{TASK}")),
        ("PATCH", format!("{task}/draft")),
        ("POST", format!("{task}/draft")),
        ("GET", format!("{task}/claim")),
        ("HEAD", "/v1/review-tasks".to_owned()),
        ("OPTIONS", "/v1/review-tasks".to_owned()),
        ("get", "/v1/review-tasks".to_owned()),
        ("Get", "/v1/review-tasks".to_owned()),
        ("GET", "/v1/review-tasks/not-a-uuid".to_owned()),
        (
            "GET",
            "/v1/review-tasks/00000000-0000-4000-8000-00000000000A".to_owned(),
        ),
        (
            "GET",
            "/v1/review-tasks/00000000000040008000000000000001".to_owned(),
        ),
        ("GET", format!("/v1/review-tasks/%7B{TASK}%7D")),
        ("GET", format!("/v1/review-tasks/urn:uuid:{TASK}")),
        ("GET", "/v1/review%2Dtasks".to_owned()),
        (
            "GET",
            "/v1/review-tasks/00000000%2D0000-4000-8000-000000000001".to_owned(),
        ),
        ("GET", format!("/v1/review-tasks%2F{TASK}")),
        ("GET", format!("/v1/review-tasks%2f{TASK}")),
        ("GET", "/v1/./review-tasks".to_owned()),
        ("GET", "/v1/x/../review-tasks".to_owned()),
        ("GET", "/v1/review-tasks;x=1".to_owned()),
        ("GET", format!("{task};x/context")),
        ("GET", "/v1/Review-Tasks".to_owned()),
        ("GET", "/V1/review-tasks".to_owned()),
        ("GET", "//v1/review-tasks".to_owned()),
        ("GET", "/v1//review-tasks".to_owned()),
        ("GET", "/v1/review-policies".to_owned()),
        ("GET", "/v2/review-tasks".to_owned()),
    ];
    for (method, relative) in near_misses {
        // No cookie: a call the sender would send answers 401, so a 403 shows
        // the shape was refused first.
        let refused = harness.run(harness.call(None, method, &relative)).await;
        if method == "HEAD" {
            // A HEAD answer has no body.
            assert_eq!(refused.status, StatusCode::FORBIDDEN);
            assert_eq!(refused.header(ANSWER_MARKER_HEADER), Some("1"));
            assert_sender_headers(&refused);
        } else {
            assert_problem(&refused, StatusCode::FORBIDDEN, "session.refused");
        }
    }
    assert_eq!(harness.casework.arrived(), 0);
}

#[tokio::test]
async fn the_sender_serves_nothing_but_the_shapes_of_its_module() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    for target in [
        "/healthz",
        "/readyz",
        "/session/sign-in",
        "/check/api/casework/v1/review-tasks",
        "/api/registry/records",
        "/api/registry/v1/review-tasks",
        "/api/casework",
        "/",
    ] {
        let call = Call {
            target: target.to_owned(),
            ..harness.get(&cookie, "")
        };
        let refused = harness.run(call).await;
        assert_problem(&refused, StatusCode::FORBIDDEN, "session.refused");
    }
    assert_eq!(harness.casework.arrived(), 0);
}

// ---------------------------------------------------------------------------
// Tests 4 and 5: browser headers and the browser rules.

#[tokio::test]
async fn browser_credentials_are_refused_before_the_session_is_read() {
    let harness = Harness::new().await;
    for (name, value) in [
        ("authorization", "Bearer browser"),
        (SOURCE_AUTHORIZATION_HEADER, "Bearer browser"),
        (SOURCE_PROFILE_HEADER, "wider-profile"),
    ] {
        let call = harness
            .call(None, "GET", "/v1/review-tasks")
            .header(name, value);
        let refused = harness.run(call).await;
        assert_problem(&refused, StatusCode::FORBIDDEN, "session.refused");
    }
    assert_eq!(harness.casework.arrived(), 0);
}

#[tokio::test]
async fn a_repeated_single_value_header_is_refused() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    for (name, value) in [
        ("cookie", format!("{SESSION_COOKIE}={cookie}")),
        ("origin", ORIGIN.to_owned()),
        ("registry-client", "page".to_owned()),
        ("sec-fetch-site", "same-origin".to_owned()),
        ("content-type", "application/json".to_owned()),
        ("idempotency-key", "key-1".to_owned()),
        ("if-match", "\"1\"".to_owned()),
        ("accept-language", "en".to_owned()),
        (
            "traceparent",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_owned(),
        ),
    ] {
        let call = harness
            .call(Some(&cookie), "POST", &decide)
            .header(name, &value)
            .header(name, &value);
        let refused = harness.run(call).await;
        assert_problem(&refused, StatusCode::BAD_REQUEST, "session.refused");
    }
    assert_eq!(harness.casework.arrived(), 0);
}

#[tokio::test]
async fn a_read_needs_the_page_header_and_a_same_origin_fetch() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    for call in [
        harness
            .get(&cookie, "/v1/review-tasks")
            .without("registry-client"),
        harness
            .get(&cookie, "/v1/review-tasks")
            .replace("registry-client", "script"),
        harness
            .get(&cookie, "/v1/review-tasks")
            .replace("sec-fetch-site", "cross-site"),
        harness
            .get(&cookie, "/v1/review-tasks")
            .replace("sec-fetch-site", "same-site"),
        harness
            .get(&cookie, "/v1/review-tasks")
            .replace("sec-fetch-site", "none"),
    ] {
        let refused = harness.run(call).await;
        assert_problem(&refused, StatusCode::FORBIDDEN, "session.refused");
    }
    assert_eq!(harness.casework.arrived(), 0);
    // A read with no Sec-Fetch-Site is a same-origin page read.
    let sent = harness
        .run(
            harness
                .get(&cookie, "/v1/review-tasks")
                .without("sec-fetch-site"),
        )
        .await;
    assert_sent(&sent);
}

#[tokio::test]
async fn a_write_needs_the_public_origin() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let claim = format!("/v1/review-tasks/{TASK}/claim");
    let draft = format!("/v1/review-tasks/{TASK}/draft");
    for call in [
        harness
            .call(Some(&cookie), "POST", &claim)
            .without("origin"),
        harness
            .call(Some(&cookie), "POST", &claim)
            .replace("origin", "https://other.example"),
        harness
            .call(Some(&cookie), "POST", &claim)
            .replace("origin", "null"),
        harness
            .call(Some(&cookie), "PUT", &draft)
            .replace("sec-fetch-site", "cross-site"),
        harness
            .call(Some(&cookie), "DELETE", &draft)
            .without("origin"),
    ] {
        let refused = harness.run(call).await;
        assert_problem(&refused, StatusCode::FORBIDDEN, "session.refused");
    }
    assert_eq!(harness.casework.arrived(), 0);
    for (method, path) in [("POST", &claim), ("PUT", &draft), ("DELETE", &draft)] {
        assert_sent(&harness.run(harness.call(Some(&cookie), method, path)).await);
    }
    assert_eq!(harness.casework.arrived(), 3);
}

// ---------------------------------------------------------------------------
// Test 6: the query.

#[tokio::test]
async fn only_the_shapes_query_names_are_sent_and_as_written() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let long = "a".repeat(513);
    let wide = format!(
        "cursor={}&reference={}&marker={}&sort={}&queue=q",
        "b".repeat(510),
        "c".repeat(510),
        "d".repeat(510),
        "e".repeat(510)
    );
    for query in [
        "unknown=1".to_owned(),
        "accessProfile=a&accessProfile=b".to_owned(),
        "%61ccessProfile=a".to_owned(),
        "access%50rofile=a".to_owned(),
        format!("cursor={long}"),
        wide,
        "limit=1&&queue=q".to_owned(),
        "limit=1&".to_owned(),
        "=1".to_owned(),
        "requestId=x".to_owned(),
    ] {
        let refused = harness
            .run(harness.get(&cookie, &format!("/v1/review-tasks?{query}")))
            .await;
        assert_problem(&refused, StatusCode::BAD_REQUEST, "session.refused");
    }
    // `requestId` is a name of the supervision list only.
    let refused = harness
        .run(harness.get(&cookie, &format!("/v1/review-tasks/{TASK}?limit=1")))
        .await;
    assert_problem(&refused, StatusCode::BAD_REQUEST, "session.refused");
    assert_eq!(harness.casework.arrived(), 0);

    let query = "accessProfile=reviewer-view&limit=20&cursor=abc%2Bdef&queue=";
    assert_sent(
        &harness
            .run(harness.get(&cookie, &format!("/v1/review-tasks?{query}")))
            .await,
    );
    assert_sent(
        &harness
            .run(harness.get(&cookie, "/v1/review-tasks/supervision?requestId=r1"))
            .await,
    );
    assert_sent(&harness.run(harness.get(&cookie, "/v1/review-tasks?")).await);
    let seen = harness.casework.seen();
    assert_eq!(
        seen[0].target,
        format!("{PEER_BASE}/v1/review-tasks?{query}")
    );
    assert_eq!(
        seen[1].target,
        format!("{PEER_BASE}/v1/review-tasks/supervision?requestId=r1")
    );
    // An empty query is no query.
    assert_eq!(seen[2].target, format!("{PEER_BASE}/v1/review-tasks"));
}

// ---------------------------------------------------------------------------
// Test 7: the session.

#[tokio::test]
async fn no_session_answers_401_before_any_body_byte() {
    let harness = Harness::new().await;
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    let unknown = random_token().expect("random");
    for cookie in [None, Some(unknown.as_str())] {
        let call = harness.call(cookie, "POST", &decide).body(stalled());
        let reply = tokio::time::timeout(Duration::from_secs(2), harness.run(call))
            .await
            .expect("a body that never arrives does not hold the answer");
        assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
    }
    assert_eq!(harness.casework.arrived(), 0);
}

#[tokio::test]
async fn a_kind_the_module_does_not_admit_is_refused() {
    let harness = Harness::new().await;
    let citizen = harness.sign_in("citizen");
    let refused = harness.run(harness.get(&citizen, "/v1/review-tasks")).await;
    assert_problem(&refused, StatusCode::FORBIDDEN, "session.refused");
    assert_eq!(harness.casework.arrived(), 0);
}

#[tokio::test]
async fn a_session_missing_either_audience_is_refused() {
    let harness = Harness::new().await;
    for audiences in [[CASEWORK], [PERSON]] {
        let cookie = harness.sign_in_for("staff", &audiences);
        let refused = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
        assert_problem(&refused, StatusCode::FORBIDDEN, "session.refused");
    }
    assert_eq!(harness.casework.arrived(), 0);
}

/// Condition 10: a send is a use of the session, as a check is.
#[tokio::test]
async fn a_send_counts_as_use_of_the_session() {
    let harness = Harness::with(Options {
        edit: Box::new(|text| format!("{text}session:\n  idleLifetimeSeconds: 300\n")),
        ..Options::default()
    })
    .await;
    let used = harness.sign_in("staff");
    let idle = harness.sign_in("staff");
    harness.clock.advance(Duration::from_secs(200));
    assert_sent(&harness.run(harness.get(&used, "/v1/review-tasks")).await);
    harness.clock.advance(Duration::from_secs(200));
    assert_sent(&harness.run(harness.get(&used, "/v1/review-tasks")).await);
    let ended = harness.run(harness.get(&idle, "/v1/review-tasks")).await;
    assert_problem(&ended, StatusCode::UNAUTHORIZED, "session.expired");
}

// ---------------------------------------------------------------------------
// Test 8: the caps.

#[tokio::test]
async fn over_the_global_cap_is_busy_at_once_with_no_body_read() {
    let harness = Harness::with(Options {
        edit: Box::new(|text| {
            text.replace(
                "      peerTransport: controlled-loopback\n",
                "      peerTransport: controlled-loopback\n      maximumConcurrentSends: 1\n      \
                 maximumConcurrentSendsPerSession: 1\n",
            )
        }),
        ..Options::default()
    })
    .await;
    let first = harness.sign_in("staff");
    let second = harness.sign_in("staff");
    harness.casework.hold();
    let held = harness.spawn(harness.get(&first, "/v1/review-tasks"));
    harness.casework.until_arrived(1).await;
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    let started = tokio::time::Instant::now();
    let busy = harness
        .run(harness.call(Some(&second), "POST", &decide).body(stalled()))
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the global cap does not wait"
    );
    assert_problem(&busy, StatusCode::SERVICE_UNAVAILABLE, "session.busy");
    assert_eq!(busy.header("retry-after"), Some("1"));
    assert_eq!(harness.casework.arrived(), 1);
    harness.casework.release();
    assert_sent(&held.await.expect("task"));
    assert_eq!(harness.sender.counts().busy, 1);
}

#[tokio::test]
async fn over_the_per_session_cap_is_busy_at_once_with_no_body_read() {
    let harness = Harness::with(Options {
        edit: Box::new(|text| {
            text.replace(
                "      peerTransport: controlled-loopback\n",
                "      peerTransport: controlled-loopback\n      maximumConcurrentSendsPerSession: 1\n",
            )
        }),
        ..Options::default()
    })
    .await;
    let cookie = harness.sign_in("staff");
    let other = harness.sign_in("staff");
    harness.casework.hold();
    let held = harness.spawn(harness.get(&cookie, "/v1/review-tasks"));
    harness.casework.until_arrived(1).await;
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    let started = tokio::time::Instant::now();
    let busy = harness
        .run(harness.call(Some(&cookie), "POST", &decide).body(stalled()))
        .await;
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the per-session cap does not wait"
    );
    assert_problem(&busy, StatusCode::SERVICE_UNAVAILABLE, "session.busy");
    assert_eq!(busy.header("retry-after"), Some("1"));
    assert_eq!(harness.casework.arrived(), 1);
    assert_eq!(harness.sender.counts().busy, 1);
    // Another session is not held up by this one's cap.
    let elsewhere = harness.spawn(harness.get(&other, "/v1/review-tasks"));
    harness.casework.until_arrived(2).await;
    harness.casework.release();
    assert_sent(&held.await.expect("task"));
    assert_sent(&elsewhere.await.expect("task"));
    // The freed slot takes the next send.
    assert_sent(
        &harness
            .run(harness.get(&cookie, "/v1/review-tasks/next"))
            .await,
    );
}

/// The session re-read and the body may use up the deadline. A send whose
/// deadline has passed is refused before the request goes out, so the peer
/// never gets a request the sender has already given up on.
#[tokio::test]
async fn a_send_past_its_deadline_is_a_request_timeout_and_never_dispatched() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a listener");
    let address = listener.local_addr().expect("an address");
    let config = crate::config::tests::load(&document_with_peer(&format!(
        "http://{address}{PEER_BASE}/"
    )))
    .unwrap_or_else(|error| panic!("{error}"));
    let (_, pair) = config.source_pair().expect("the file has a source pair");
    let peer = Peer::new(
        pair,
        PeerPolicy::RefuseDevelopmentPeer,
        None,
        Duration::from_secs(5),
    )
    .expect("the peer builds");
    let tokens = Pair::new(
        registry_platform_httputil::BearerToken::new("casework-token".to_owned()).expect("a token"),
        registry_platform_httputil::BearerToken::new("source-token".to_owned()).expect("a token"),
    );
    let outgoing = Outgoing {
        method: "GET",
        relative: "/v1/review-tasks",
        query: None,
        profile: "proposal-reviewer",
        copied: Vec::new(),
        body: None,
    };
    let sent = peer.send(outgoing, &tokens, Instant::now()).await;
    assert!(matches!(sent, Err(Failure::RequestTimeout)), "{sent:?}");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), listener.accept())
            .await
            .is_err(),
        "no connection to the peer"
    );
}

#[tokio::test]
async fn a_session_ended_while_its_body_arrives_sends_nothing() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let (body, gate) = gated();
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    let pending = harness.spawn(harness.call(Some(&cookie), "POST", &decide).body(gate));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(harness
        .store
        .remove(&SessionKey::of_cookie(&cookie))
        .is_some());
    body.send(Bytes::from_static(br#"{"note":"x"}"#))
        .expect("the sender reads the body");
    let reply = pending.await.expect("task");
    assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
    assert_eq!(harness.casework.arrived(), 0);
}

#[tokio::test]
async fn a_token_that_falls_due_while_the_body_arrives_is_renewed_before_the_send() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let casework = harness.bearer(&cookie, CASEWORK);
    let source = harness.bearer(&cookie, PERSON);
    harness.clock.advance(Duration::from_secs(230));
    let (body, gate) = gated();
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    let pending = harness.spawn(harness.call(Some(&cookie), "POST", &decide).body(gate));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(harness.issuer.refresh_calls(), 0, "not due when read first");
    harness.clock.advance(Duration::from_secs(20));
    body.send(Bytes::from_static(br#"{"note":"x"}"#))
        .expect("the sender reads the body");
    assert_sent(&pending.await.expect("task"));
    assert_eq!(harness.issuer.refresh_calls(), 2);
    let seen = harness.casework.seen().pop().expect("sent");
    assert_ne!(seen.values("authorization"), [casework]);
    assert_ne!(seen.values(SOURCE_AUTHORIZATION_HEADER), [source]);
    assert_eq!(
        seen.values("authorization"),
        [harness.bearer(&cookie, CASEWORK)]
    );
    assert_eq!(
        seen.values(SOURCE_AUTHORIZATION_HEADER),
        [harness.bearer(&cookie, PERSON)]
    );
}

// ---------------------------------------------------------------------------
// Test 9: one deadline.

#[tokio::test]
async fn a_body_that_does_not_arrive_in_time_answers_408() {
    let harness = Harness::with(Options {
        deadline: Duration::from_millis(300),
        ..Options::default()
    })
    .await;
    let cookie = harness.sign_in("staff");
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    let started = tokio::time::Instant::now();
    let reply = harness
        .run(harness.call(Some(&cookie), "POST", &decide).body(stalled()))
        .await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_problem(
        &reply,
        StatusCode::REQUEST_TIMEOUT,
        "session.request-timeout",
    );
    assert_eq!(harness.casework.arrived(), 0);
    assert_eq!(harness.sender.counts().request_timeouts, 1);
}

#[tokio::test]
async fn a_peer_that_does_not_answer_in_time_answers_504() {
    let harness = Harness::with(Options {
        deadline: Duration::from_millis(300),
        ..Options::default()
    })
    .await;
    let cookie = harness.sign_in("staff");
    harness.casework.answer(Answer {
        delay: Duration::from_secs(3),
        ..Answer::default()
    });
    let started = tokio::time::Instant::now();
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_problem(
        &reply,
        StatusCode::GATEWAY_TIMEOUT,
        "session.upstream-timeout",
    );

    harness.casework.answer(Answer {
        trickle: true,
        ..Answer::default()
    });
    let started = tokio::time::Instant::now();
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_problem(
        &reply,
        StatusCode::GATEWAY_TIMEOUT,
        "session.upstream-timeout",
    );
    assert_eq!(harness.sender.counts().peer_timeouts, 2);
}

// ---------------------------------------------------------------------------
// Test 10 and condition 7 (c): renewal through the check's machinery.

#[tokio::test]
async fn a_due_casework_token_is_renewed_before_the_send() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let old = harness.bearer(&cookie, CASEWORK);
    harness.clock.advance(Duration::from_secs(250));
    // A check on a BReg route renews the source token, so only the Casework
    // token is due when the sender reads the session.
    let session = format!("{SESSION_COOKIE}={cookie}");
    let checked = harness
        .check(
            "GET",
            "/check/api/registry/records",
            &[("cookie", &session)],
        )
        .await;
    assert_eq!(checked.status, StatusCode::OK);
    let source = harness.bearer(&cookie, PERSON);
    assert_sent(&harness.run(harness.get(&cookie, "/v1/review-tasks")).await);
    assert_eq!(harness.issuer.refresh_resources(), [PERSON, CASEWORK]);
    let seen = harness.casework.seen().pop().expect("sent");
    let renewed = harness.bearer(&cookie, CASEWORK);
    assert_ne!(renewed, old);
    assert_eq!(seen.values("authorization"), [renewed]);
    assert_eq!(seen.values(SOURCE_AUTHORIZATION_HEADER), [source]);
}

#[tokio::test]
async fn both_audiences_due_are_renewed_in_one_send() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let casework = harness.bearer(&cookie, CASEWORK);
    let source = harness.bearer(&cookie, PERSON);
    harness.clock.advance(Duration::from_secs(301));
    assert_sent(&harness.run(harness.get(&cookie, "/v1/review-tasks")).await);
    assert_eq!(harness.issuer.refresh_calls(), 2);
    let mut resources = harness.issuer.refresh_resources();
    resources.sort();
    assert_eq!(resources, [PERSON, CASEWORK]);
    let seen = harness.casework.seen().pop().expect("sent");
    assert_ne!(seen.values("authorization"), [casework]);
    assert_ne!(seen.values(SOURCE_AUTHORIZATION_HEADER), [source]);
    assert_eq!(
        seen.values("authorization"),
        [harness.bearer(&cookie, CASEWORK)]
    );
    assert_eq!(
        seen.values(SOURCE_AUTHORIZATION_HEADER),
        [harness.bearer(&cookie, PERSON)]
    );
}

#[tokio::test]
async fn a_send_dropped_during_a_renewal_still_stores_the_rotated_token() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let old = harness.bearer(&cookie, CASEWORK);
    let first = harness
        .store
        .refresh_token(&SessionKey::of_cookie(&cookie), CASEWORK)
        .expect("refresh");
    harness.clock.advance(Duration::from_secs(250));
    harness.issuer.close_gate();
    let task = harness.spawn(harness.get(&cookie, "/v1/review-tasks"));
    harness.issuer.refresh_started().await;
    task.abort();
    assert!(task.await.expect_err("aborted").is_cancelled());
    harness.issuer.open_gate();
    tokio::time::timeout(Duration::from_secs(5), async {
        while harness.bearer(&cookie, CASEWORK) == old {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the renewal finished and was stored");
    let rotated = harness
        .store
        .refresh_token(&SessionKey::of_cookie(&cookie), CASEWORK)
        .expect("refresh");
    assert_ne!(rotated.expose(), first.expose());
    assert!(!harness.issuer.family_revoked(&rotated));
    assert_eq!(harness.casework.arrived(), 0);
}

#[tokio::test]
async fn the_sender_shares_the_renewal_permits_with_the_check() {
    let harness = Harness::with(Options {
        refresh_limit: Some(1),
        ..Options::default()
    })
    .await;
    let checking = harness.sign_in("staff");
    let sending = harness.sign_in("staff");
    harness.clock.advance(Duration::from_secs(301));
    harness.issuer.close_gate();
    let check = harness.check.clone();
    let request = axum::http::Request::builder()
        .uri("/check/api/registry/records")
        .header("cookie", format!("{SESSION_COOKIE}={checking}"))
        .body(Body::empty())
        .expect("request");
    let held = tokio::spawn(async move { check.oneshot(request).await.expect("response") });
    harness.issuer.refresh_started().await;
    // The check holds the one permit at the issuer's gate: the sender's
    // expired tokens cannot be renewed.
    let reply = harness.run(harness.get(&sending, "/v1/review-tasks")).await;
    assert_problem(
        &reply,
        StatusCode::SERVICE_UNAVAILABLE,
        "session.unavailable",
    );
    assert_eq!(harness.issuer.refresh_calls(), 1);
    assert_eq!(harness.casework.arrived(), 0);
    harness.issuer.open_gate();
    assert_eq!(held.await.expect("task").status(), StatusCode::OK);
}

#[tokio::test]
async fn a_send_over_its_session_cap_is_busy_without_waiting_on_the_sessions_renewal() {
    let harness = Harness::with(Options {
        edit: Box::new(|text| {
            text.replace(
                "      peerTransport: controlled-loopback\n",
                "      peerTransport: controlled-loopback\n      maximumConcurrentSendsPerSession: 1\n",
            )
        }),
        ..Options::default()
    })
    .await;
    let cookie = harness.sign_in("staff");
    harness.clock.advance(Duration::from_secs(301));
    harness.issuer.close_gate();
    let renewing = harness.spawn(harness.get(&cookie, "/v1/review-tasks"));
    harness.issuer.refresh_started().await;
    // The first send holds the session's one slot while it waits for the
    // renewal: the next is refused at once, not queued behind it.
    let started = tokio::time::Instant::now();
    let busy = harness
        .run(harness.get(&cookie, "/v1/review-tasks/next"))
        .await;
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the per-session cap is taken before any renewal wait"
    );
    assert_problem(&busy, StatusCode::SERVICE_UNAVAILABLE, "session.busy");
    assert_eq!(busy.header("retry-after"), Some("1"));
    harness.issuer.open_gate();
    assert_sent(&renewing.await.expect("task"));
    assert_eq!(harness.casework.arrived(), 1);
}

#[tokio::test]
async fn a_deadline_that_passes_during_a_renewal_is_a_request_timeout() {
    let harness = Harness::with(Options {
        deadline: Duration::from_millis(500),
        ..Options::default()
    })
    .await;
    let cookie = harness.sign_in("staff");
    harness.clock.advance(Duration::from_secs(301));
    harness.issuer.close_gate();
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_problem(
        &reply,
        StatusCode::REQUEST_TIMEOUT,
        "session.request-timeout",
    );
    assert_eq!(harness.casework.arrived(), 0);
    harness.issuer.open_gate();
}

#[tokio::test]
async fn no_body_byte_is_read_once_a_renewal_has_used_up_the_deadline() {
    let harness = Harness::with(Options {
        deadline: Duration::from_millis(500),
        ..Options::default()
    })
    .await;
    let cookie = harness.sign_in("staff");
    // Due but still valid: the renewal waits at the issuer until the deadline,
    // and the session read after it still finds both tokens valid.
    harness.clock.advance(Duration::from_secs(250));
    harness.issuer.close_gate();
    let polls = Arc::new(AtomicUsize::new(0));
    let body = Body::new(Watched(
        polls.clone(),
        Some(Bytes::from_static(br#"{"note":"x"}"#)),
    ));
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    let reply = harness
        .run(harness.call(Some(&cookie), "POST", &decide).body(body))
        .await;
    assert_problem(
        &reply,
        StatusCode::REQUEST_TIMEOUT,
        "session.request-timeout",
    );
    assert_eq!(polls.load(Ordering::SeqCst), 0, "the body was read");
    assert_eq!(harness.casework.arrived(), 0);
    harness.issuer.open_gate();
}

#[tokio::test]
async fn an_expired_token_while_the_issuer_is_unreachable_answers_503() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    harness.issuer.set_unavailable(true);
    harness.clock.advance(Duration::from_secs(301));
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_problem(
        &reply,
        StatusCode::SERVICE_UNAVAILABLE,
        "session.unavailable",
    );
    // During the backoff, too.
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_problem(
        &reply,
        StatusCode::SERVICE_UNAVAILABLE,
        "session.unavailable",
    );
    assert_eq!(harness.casework.arrived(), 0);
    // A due but valid token is still sent while the issuer is unreachable.
    let fresh = harness.sign_in("staff");
    harness.clock.advance(Duration::from_secs(250));
    assert_sent(&harness.run(harness.get(&fresh, "/v1/review-tasks")).await);
}

#[tokio::test]
async fn a_refused_renewal_ends_the_session() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let refresh = harness
        .store
        .refresh_token(&SessionKey::of_cookie(&cookie), PERSON)
        .expect("refresh");
    crate::grants::Grants::revoke(&harness.issuer, "staff", &refresh)
        .await
        .expect("revoked");
    harness.clock.advance(Duration::from_secs(301));
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_problem(&reply, StatusCode::UNAUTHORIZED, "session.expired");
    assert!(harness
        .store
        .live(&SessionKey::of_cookie(&cookie))
        .is_none());
    assert_eq!(harness.casework.arrived(), 0);
}

// ---------------------------------------------------------------------------
// Test 11 and condition 7 (d): the request body and its encoding.

#[tokio::test]
async fn a_body_over_the_bound_is_refused_with_no_upstream_connection() {
    let harness = Harness::with(Options {
        edit: Box::new(|text| {
            text.replace(
                "      peerTransport: controlled-loopback\n",
                "      peerTransport: controlled-loopback\n      maximumRequestBytes: 64\n",
            )
        }),
        ..Options::default()
    })
    .await;
    let cookie = harness.sign_in("staff");
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    let large = format!(r#"{{"note":"{}"}}"#, "x".repeat(64));
    // Declared too large.
    let refused = harness
        .run(
            harness
                .call(Some(&cookie), "POST", &decide)
                .header("content-length", &large.len().to_string())
                .body(Body::from(large.clone())),
        )
        .await;
    assert_problem(&refused, StatusCode::PAYLOAD_TOO_LARGE, "session.refused");
    // Too large without a declared length.
    let refused = harness
        .run(
            harness
                .call(Some(&cookie), "POST", &decide)
                .body(Body::new(Trickle(Some(Bytes::from(large))))),
        )
        .await;
    assert_problem(&refused, StatusCode::PAYLOAD_TOO_LARGE, "session.refused");
    assert_eq!(harness.casework.arrived(), 0);
    let fits = format!(r#"{{"note":"{}"}}"#, "x".repeat(50));
    assert_sent(
        &harness
            .run(
                harness
                    .call(Some(&cookie), "POST", &decide)
                    .body(Body::from(fits)),
            )
            .await,
    );
}

#[tokio::test]
async fn a_body_that_is_not_declared_json_is_refused() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    for content_type in [
        Some("text/plain"),
        Some("application/json-seq"),
        Some("application/jsonx"),
        Some("application/json; charset=latin1"),
        Some("application/problem+json"),
        Some("multipart/form-data; boundary=x"),
        None,
    ] {
        let mut call = harness
            .call(Some(&cookie), "POST", &decide)
            .without("content-type");
        if let Some(content_type) = content_type {
            call = call.header("content-type", content_type);
        }
        let refused = harness.run(call).await;
        assert_problem(
            &refused,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "session.refused",
        );
    }
    assert_eq!(harness.casework.arrived(), 0);
    for content_type in ["application/json; charset=utf-8", "Application/JSON"] {
        let call = harness
            .call(Some(&cookie), "POST", &decide)
            .replace("content-type", content_type);
        assert_sent(&harness.run(call).await);
    }
    // The bytes are sent as they came: no parse, no rewrite.
    let call = harness
        .call(Some(&cookie), "POST", &decide)
        .body(Body::from("{ \"a\" : 1 }"));
    assert_sent(&harness.run(call).await);
    assert_eq!(
        harness.casework.seen().pop().expect("sent").body,
        b"{ \"a\" : 1 }"
    );
}

#[tokio::test]
async fn a_body_on_a_shape_that_takes_none_is_refused() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let claim = format!("/v1/review-tasks/{TASK}/claim");
    let draft = format!("/v1/review-tasks/{TASK}/draft");
    for call in [
        harness
            .get(&cookie, "/v1/review-tasks")
            .body(Body::from("{}")),
        harness
            .get(&cookie, "/v1/review-tasks")
            .header("transfer-encoding", "chunked"),
        harness
            .get(&cookie, "/v1/review-tasks")
            .header("content-length", "2"),
        harness
            .call(Some(&cookie), "POST", &claim)
            .body(Body::from("{}")),
        harness
            .call(Some(&cookie), "DELETE", &draft)
            .header("content-length", "2")
            .body(Body::from("{}")),
    ] {
        let refused = harness.run(call).await;
        assert_problem(&refused, StatusCode::BAD_REQUEST, "session.refused");
    }
    assert_eq!(harness.casework.arrived(), 0);
    assert_sent(
        &harness
            .run(
                harness
                    .call(Some(&cookie), "POST", &claim)
                    .header("content-length", "0"),
            )
            .await,
    );
}

#[tokio::test]
async fn a_browser_content_encoding_is_refused() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    for call in [
        harness
            .call(Some(&cookie), "POST", &decide)
            .header("content-encoding", "gzip"),
        harness
            .call(Some(&cookie), "POST", &decide)
            .header("content-encoding", "identity"),
        harness
            .get(&cookie, "/v1/review-tasks")
            .header("content-encoding", "br"),
    ] {
        let refused = harness.run(call).await;
        assert_problem(&refused, StatusCode::BAD_REQUEST, "session.refused");
    }
    assert_eq!(harness.casework.arrived(), 0);
}

// ---------------------------------------------------------------------------
// Test 12: the outgoing request.

#[tokio::test]
async fn the_peer_receives_the_pair_the_profile_and_allow_listed_headers_only() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    let traceparent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let call = harness
        .call(Some(&cookie), "POST", &decide)
        .header("idempotency-key", "decide-1")
        .header("if-match", "\"7\"")
        .header("accept", "application/json")
        .header("accept-language", "fr")
        .header("traceparent", traceparent)
        .header("accept-encoding", "gzip, br")
        .header("host", "other.example")
        .header("x-forwarded-for", "192.0.2.1")
        .header("x-forwarded-host", "other.example")
        .header("forwarded", "for=192.0.2.1")
        .header("x-custom", "kept-out")
        .header("user-agent", "browser")
        .header("referer", "https://app.example/staff/");
    assert_sent(&harness.run(call).await);
    let seen = harness.casework.seen().pop().expect("sent");
    assert_eq!(
        seen.values("authorization"),
        [harness.bearer(&cookie, CASEWORK)]
    );
    assert_eq!(
        seen.values(SOURCE_AUTHORIZATION_HEADER),
        [harness.bearer(&cookie, PERSON)]
    );
    assert_eq!(seen.values(SOURCE_PROFILE_HEADER), ["proposal-reviewer"]);
    assert_eq!(seen.values("idempotency-key"), ["decide-1"]);
    assert_eq!(seen.values("if-match"), ["\"7\""]);
    assert_eq!(seen.values("accept"), ["application/json"]);
    assert_eq!(seen.values("accept-language"), ["fr"]);
    assert_eq!(seen.values("traceparent"), [traceparent]);
    assert_eq!(seen.values("accept-encoding"), ["identity"]);
    assert_eq!(seen.values("content-type"), ["application/json"]);
    assert_eq!(seen.values("host"), [harness.casework.address.to_string()]);
    let allowed = [
        "authorization",
        SOURCE_AUTHORIZATION_HEADER,
        SOURCE_PROFILE_HEADER,
        "idempotency-key",
        "if-match",
        "accept",
        "accept-language",
        "traceparent",
        "accept-encoding",
        "content-type",
        "content-length",
        "host",
    ];
    for name in seen.headers.keys() {
        assert!(allowed.contains(&name.as_str()), "{name} reached Casework");
    }
}

#[tokio::test]
async fn a_read_carries_no_write_headers_and_bad_header_syntax_is_refused() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let call = harness
        .get(&cookie, "/v1/review-tasks")
        .header("idempotency-key", "read-1")
        .header("if-match", "\"7\"");
    assert_sent(&harness.run(call).await);
    let seen = harness.casework.seen().pop().expect("sent");
    assert!(seen.values("idempotency-key").is_empty());
    assert!(seen.values("if-match").is_empty());
    assert!(seen.values("content-type").is_empty());
    for (name, value) in [
        ("traceparent", "not-a-trace"),
        ("accept", &*"k".repeat(300)),
        ("accept-language", "fr\u{e9}"),
    ] {
        let call = harness.get(&cookie, "/v1/review-tasks").header(name, value);
        let refused = harness.run(call).await;
        assert_problem(&refused, StatusCode::BAD_REQUEST, "session.refused");
    }
    assert_eq!(harness.casework.arrived(), 1);
}

/// Condition 1: the profile is the one fixed for the session's kind.
#[tokio::test]
async fn each_kind_sends_its_own_source_profile() {
    let harness = Harness::with(Options {
        edit: Box::new(|text| {
            text.replace(
                "    signIns: [staff]\n",
                "    signIns: [staff, supervisor]\n",
            )
            .replace(
                "        staff: proposal-reviewer\n",
                "        staff: proposal-reviewer\n        supervisor: proposal-supervisor\n",
            )
            .replace(
                "    scopes: [registry:read, casework:work]\n",
                "    scopes: [registry:read, casework:work]\n  supervisor:\n    clientId: \
                     supervisor-app\n    clientSecretRef: secret:file/supervisor-secret\n    \
                     scopes: [casework:work]\n",
            )
        }),
        ..Options::default()
    })
    .await;
    let staff = harness.sign_in("staff");
    let supervisor = harness.sign_in("supervisor");
    assert_sent(&harness.run(harness.get(&staff, "/v1/review-tasks")).await);
    assert_sent(
        &harness
            .run(harness.get(&supervisor, "/v1/review-tasks/supervision"))
            .await,
    );
    let seen = harness.casework.seen();
    assert_eq!(seen[0].values(SOURCE_PROFILE_HEADER), ["proposal-reviewer"]);
    assert_eq!(
        seen[1].values(SOURCE_PROFILE_HEADER),
        ["proposal-supervisor"]
    );
}

// ---------------------------------------------------------------------------
// Test 13: the answer.

#[tokio::test]
async fn an_answer_carries_only_allow_listed_headers_and_the_senders_own() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    harness.casework.answer(Answer {
        status: StatusCode::CREATED,
        headers: [
            ("content-type", "application/json; charset=utf-8"),
            ("etag", "\"8\""),
            ("retry-after", "3"),
            ("content-language", "fr"),
            ("registry-posture", "production"),
            ("set-cookie", "session=stolen; Path=/"),
            (ANSWER_MARKER_HEADER, "1"),
            ("x-powered-by", "casework"),
            ("location", "/v1/review-tasks/x"),
            ("access-control-allow-origin", "*"),
            ("cache-control", "public, max-age=600"),
            ("content-security-policy", "default-src *"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .to_vec(),
        body: br#"{"id":"x"}"#.to_vec(),
        ..Answer::default()
    });
    let claim = format!("/v1/review-tasks/{TASK}/claim");
    let reply = harness
        .run(harness.call(Some(&cookie), "POST", &claim))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    assert_eq!(reply.body, br#"{"id":"x"}"#);
    assert_sender_headers(&reply);
    assert!(reply.headers.get(ANSWER_MARKER_HEADER).is_none());
    let mut names: Vec<&str> = reply.headers.keys().map(|name| name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "cache-control",
            "content-language",
            "content-length",
            "content-security-policy",
            "content-type",
            "etag",
            "registry-posture",
            "retry-after",
            "x-content-type-options",
        ]
    );
    assert_eq!(reply.header("etag"), Some("\"8\""));
    assert_eq!(
        reply.header("content-type"),
        Some("application/json; charset=utf-8")
    );
}

#[tokio::test]
async fn a_casework_problem_and_an_empty_answer_pass_unmarked() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    harness.casework.answer(Answer {
        status: StatusCode::CONFLICT,
        headers: vec![(
            "content-type".to_owned(),
            "application/problem+json".to_owned(),
        )],
        body: br#"{"code":"casework.conflict"}"#.to_vec(),
        ..Answer::default()
    });
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert!(reply.headers.get(ANSWER_MARKER_HEADER).is_none());
    assert_eq!(reply.json()["code"], "casework.conflict");
    assert_sender_headers(&reply);

    harness.casework.answer(Answer {
        status: StatusCode::NO_CONTENT,
        headers: Vec::new(),
        body: Vec::new(),
        ..Answer::default()
    });
    let draft = format!("/v1/review-tasks/{TASK}/draft");
    let reply = harness
        .run(harness.call(Some(&cookie), "DELETE", &draft))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.body.is_empty());
    assert_sender_headers(&reply);
}

#[tokio::test]
async fn a_peer_answer_outside_the_rules_is_refused_as_upstream_unavailable() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let json = || vec![("content-type".to_owned(), "application/json".to_owned())];
    let answers = [
        // Not JSON.
        Answer {
            headers: vec![("content-type".to_owned(), "text/html".to_owned())],
            body: b"<script>alert(1)</script>".to_vec(),
            ..Answer::default()
        },
        Answer {
            headers: Vec::new(),
            body: b"{}".to_vec(),
            ..Answer::default()
        },
        Answer {
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("content-type".to_owned(), "text/html".to_owned()),
            ],
            ..Answer::default()
        },
        // A redirect.
        Answer {
            status: StatusCode::FOUND,
            headers: vec![("location".to_owned(), "https://other.example/".to_owned())],
            body: Vec::new(),
            ..Answer::default()
        },
        Answer {
            status: StatusCode::NOT_MODIFIED,
            headers: Vec::new(),
            body: Vec::new(),
            ..Answer::default()
        },
        // An encoded body.
        Answer {
            headers: [
                json(),
                vec![("content-encoding".to_owned(), "gzip".to_owned())],
            ]
            .concat(),
            ..Answer::default()
        },
        Answer {
            headers: [
                json(),
                vec![("content-encoding".to_owned(), "identity".to_owned())],
            ]
            .concat(),
            ..Answer::default()
        },
        // Over 4 MiB.
        Answer {
            body: [b"[".to_vec(), vec![b' '; 4 * 1024 * 1024], b"]".to_vec()].concat(),
            ..Answer::default()
        },
    ];
    for answer in answers {
        harness.casework.answer(answer);
        let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
        assert_problem(
            &reply,
            StatusCode::BAD_GATEWAY,
            "session.upstream-unavailable",
        );
    }
    // Exactly 4 MiB passes.
    harness.casework.answer(Answer {
        body: [
            b"[".to_vec(),
            vec![b' '; 4 * 1024 * 1024 - 2],
            b"]".to_vec(),
        ]
        .concat(),
        ..Answer::default()
    });
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body.len(), 4 * 1024 * 1024);
}

const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

#[tokio::test]
async fn a_well_formed_answer_traceparent_passes_and_any_other_is_dropped() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let answer = |traceparents: &[&str]| {
        let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
        headers.extend(
            traceparents
                .iter()
                .map(|value| ("traceparent".to_owned(), (*value).to_owned())),
        );
        Answer {
            headers,
            ..Answer::default()
        }
    };
    harness.casework.answer(answer(&[TRACEPARENT]));
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_sent(&reply);
    assert_eq!(reply.header("traceparent"), Some(TRACEPARENT));

    for refused in [
        vec!["00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01"],
        vec!["01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"],
        vec!["00-00000000000000000000000000000000-00f067aa0ba902b7-01"],
        vec!["00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"],
        vec!["00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"],
        vec!["00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1"],
        vec![TRACEPARENT, TRACEPARENT],
    ] {
        harness.casework.answer(answer(&refused));
        let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
        assert_sent(&reply);
        assert!(reply.headers.get("traceparent").is_none(), "{refused:?}");
    }
}

/// Casework answers a draft read with no draft with an empty 404 that carries
/// its trace context: the browser receives both.
#[tokio::test]
async fn an_empty_casework_not_found_passes_with_its_traceparent() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    harness.casework.answer(Answer {
        status: StatusCode::NOT_FOUND,
        headers: vec![("traceparent".to_owned(), TRACEPARENT.to_owned())],
        body: Vec::new(),
        ..Answer::default()
    });
    let draft = format!("/v1/review-tasks/{TASK}/draft");
    let reply = harness.run(harness.get(&cookie, &draft)).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert!(reply.body.is_empty());
    assert!(reply.headers.get(ANSWER_MARKER_HEADER).is_none());
    assert!(reply.headers.get(header::CONTENT_TYPE).is_none());
    assert_eq!(reply.header("traceparent"), Some(TRACEPARENT));
    assert_sender_headers(&reply);
}

/// `text` with every character written as a JSON `\uXXXX` escape.
fn unicode_escaped(text: &str) -> String {
    text.chars()
        .map(|character| format!("\\u{:04x}", u32::from(character)))
        .collect()
}

#[tokio::test]
async fn an_answer_that_echoes_a_token_in_json_escapes_is_refused() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let mut echoes = 0;
    for audience in [CASEWORK, PERSON] {
        let token = harness.token(&cookie, audience);
        let (head, tail) = token.split_at(token.len() / 2);
        for written in [
            unicode_escaped(&token),
            format!("{head}{}", unicode_escaped(tail)),
            token.replace('.', "\\u002E"),
            format!("\\u{:04X}{}", u32::from(token.as_bytes()[0]), &token[1..]),
        ] {
            assert!(!written.contains(&token));
            harness.casework.answer(Answer {
                body: format!(r#"{{"seen":"{written}"}}"#).into_bytes(),
                ..Answer::default()
            });
            let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
            assert_problem(
                &reply,
                StatusCode::BAD_GATEWAY,
                "session.upstream-unavailable",
            );
            echoes += 1;
        }
    }
    assert_eq!(harness.sender.counts().token_echoes, echoes);
    // Escapes that spell no token, and a solidus escape, still pass.
    harness.casework.answer(Answer {
        body: br#"{"note":"line\nbreak \u00e9 \/ \"quoted\""}"#.to_vec(),
        ..Answer::default()
    });
    assert_sent(&harness.run(harness.get(&cookie, "/v1/review-tasks")).await);
}

#[tokio::test]
async fn an_answer_that_echoes_a_token_is_refused() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    for audience in [CASEWORK, PERSON] {
        let token = harness.token(&cookie, audience);
        harness.casework.answer(Answer {
            body: format!(r#"{{"seen":"{token}"}}"#).into_bytes(),
            ..Answer::default()
        });
        let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
        assert_problem(
            &reply,
            StatusCode::BAD_GATEWAY,
            "session.upstream-unavailable",
        );
        assert!(!String::from_utf8_lossy(&reply.body).contains(&token));
        harness.casework.answer(Answer {
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("x-debug".to_owned(), format!("Bearer {token}")),
            ],
            ..Answer::default()
        });
        let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
        assert_problem(
            &reply,
            StatusCode::BAD_GATEWAY,
            "session.upstream-unavailable",
        );
    }
    assert_eq!(harness.sender.counts().token_echoes, 4);
}

#[tokio::test]
async fn a_development_peer_is_refused_in_production_only() {
    let production = Harness::new().await;
    let development = Harness::with(Options {
        peer_policy: PeerPolicy::AcceptDevelopmentPeer,
        ..Options::default()
    })
    .await;
    for harness in [&production, &development] {
        harness.casework.answer(Answer {
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("registry-posture".to_owned(), "development".to_owned()),
            ],
            ..Answer::default()
        });
    }
    let cookie = production.sign_in("staff");
    let reply = production
        .run(production.get(&cookie, "/v1/review-tasks"))
        .await;
    assert_problem(
        &reply,
        StatusCode::BAD_GATEWAY,
        "session.upstream-unavailable",
    );
    let cookie = development.sign_in("staff");
    let reply = development
        .run(development.get(&cookie, "/v1/review-tasks"))
        .await;
    assert_sent(&reply);
    assert_eq!(reply.header("registry-posture"), Some("development"));
}

#[tokio::test]
async fn a_peer_that_refuses_the_connection_answers_502() {
    let harness = Harness::with(Options {
        edit: Box::new(|text| {
            let peer = closed_peer();
            text.lines()
                .map(|line| {
                    if line.starts_with("      peer: ") {
                        format!("      peer: {peer}")
                    } else {
                        line.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
                + "\n"
        }),
        ..Options::default()
    })
    .await;
    let cookie = harness.sign_in("staff");
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_problem(
        &reply,
        StatusCode::BAD_GATEWAY,
        "session.upstream-unavailable",
    );
    assert_eq!(harness.sender.counts().peer_failures, 1);
}

// ---------------------------------------------------------------------------
// Test 14: the peer's certificate chains to the configured bundle only.

/// A TLS peer on loopback whose certificate a fresh CA signed. Answers every
/// request with an empty JSON object. Returns its address, the CA in PEM, and
/// a count of requests it answered.
async fn tls_peer() -> (SocketAddr, String, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let (authority, authority_key, authority_pem) = certificate_authority();
    let server_key = rcgen::KeyPair::generate().expect("server key");
    let server = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .expect("server parameters")
        .signed_by(
            &server_key,
            &rcgen::Issuer::from_params(&authority, &authority_key),
        )
        .expect("the CA signs the server certificate");
    let server_config = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![server.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .expect("TLS server configuration");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TLS peer");
    let address = listener.local_addr().expect("address");
    let answered = Arc::new(AtomicUsize::new(0));
    let count = answered.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let count = count.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                let mut request = Vec::new();
                let mut chunk = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => request.extend_from_slice(&chunk[..read]),
                    }
                }
                count.fetch_add(1, Ordering::SeqCst);
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, authority_pem, answered)
}

fn certificate_authority() -> (rcgen::CertificateParams, rcgen::KeyPair, String) {
    let mut authority = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().expect("CA key");
    let certificate = authority.self_signed(&key).expect("CA certificate");
    (authority, key, pem(certificate.der()))
}

fn pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

async fn tls_harness(trust_the_peer: bool) -> (Harness, Arc<AtomicUsize>) {
    let (address, peer_ca, answered) = tls_peer().await;
    let bundle = if trust_the_peer {
        peer_ca
    } else {
        certificate_authority().2
    };
    let harness = Harness::with(Options {
        peer: Some(format!("https://{address}/")),
        ca_bundle: Some(bundle.into_bytes()),
        ..Options::default()
    })
    .await;
    (harness, answered)
}

#[tokio::test]
async fn a_peer_under_the_bundled_ca_is_reached() {
    let (harness, answered) = tls_harness(true).await;
    let cookie = harness.sign_in("staff");
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_sent(&reply);
    assert_eq!(reply.body, b"{}");
    assert_eq!(answered.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_peer_whose_certificate_chains_to_another_ca_is_refused() {
    let (harness, answered) = tls_harness(false).await;
    let cookie = harness.sign_in("staff");
    let reply = harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    assert_problem(
        &reply,
        StatusCode::BAD_GATEWAY,
        "session.upstream-unavailable",
    );
    assert_eq!(answered.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_https_peer_needs_a_readable_bundle() {
    let text = crate::config::source_pair_tests::paired();
    let config = Arc::new(crate::config::tests::load(&text).expect("config"));
    let clock = Arc::new(ManualClock::new());
    let store = Arc::new(Store::new(clock.clone(), 10, 10));
    let checker = Checker::new(config.clone(), store, FakeIssuer::new(clock));
    for bundle in [None, Some(&b"not a certificate"[..])] {
        assert!(Sender::new(
            config.clone(),
            checker.clone(),
            PeerPolicy::RefuseDevelopmentPeer,
            bundle,
        )
        .is_err());
    }
}

// ---------------------------------------------------------------------------
// Test 15: the check and the sender keep to their own calls.

#[tokio::test]
async fn no_check_response_on_a_casework_route_carries_the_source_bearer() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let source = harness.bearer(&cookie, PERSON);
    let casework = harness.bearer(&cookie, CASEWORK);
    let session = format!("{SESSION_COOKIE}={cookie}");
    let page = [
        ("cookie", session.as_str()),
        ("registry-client", "page"),
        ("origin", ORIGIN),
        ("sec-fetch-site", "same-origin"),
    ];
    let mut targets: Vec<(String, String)> = SHAPES
        .iter()
        .map(|shape| (shape.method.to_owned(), concrete(shape.path)))
        .collect();
    targets.extend(
        [
            ("GET", "/v1/review-policies".to_owned()),
            ("HEAD", "/v1/review-policies".to_owned()),
            ("POST", format!("/v1/review-tasks/{TASK}/release")),
            ("GET", format!("/v1/review-tasks/{TASK}/")),
        ]
        .map(|(method, path)| (method.to_owned(), path)),
    );
    let mut allowed = 0;
    for (method, path) in targets {
        let reply = harness
            .check(&method, &format!("/check{PREFIX}{path}"), &page)
            .await;
        assert!(reply.headers.get(SOURCE_AUTHORIZATION_HEADER).is_none());
        for value in reply.headers.values() {
            assert_ne!(
                value.to_str().ok(),
                Some(source.as_str()),
                "{method} {path}"
            );
        }
        if reply.status == StatusCode::OK {
            allowed += 1;
            assert_eq!(reply.header("authorization"), Some(casework.as_str()));
            assert!(reply
                .header("x-envoy-auth-headers-to-remove")
                .expect("removals")
                .split(',')
                .any(|name| name == SOURCE_AUTHORIZATION_HEADER));
        }
    }
    assert_eq!(
        allowed, 4,
        "the calls outside the shapes reach the check as before"
    );
}

#[tokio::test]
async fn the_check_refuses_every_sender_shape() {
    let harness = Harness::new().await;
    let cookie = harness.sign_in("staff");
    let session = format!("{SESSION_COOKIE}={cookie}");
    let page = [
        ("cookie", session.as_str()),
        ("registry-client", "page"),
        ("origin", ORIGIN),
        ("sec-fetch-site", "same-origin"),
    ];
    for shape in SHAPES {
        let target = format!("/check{PREFIX}{}?accessProfile=a", concrete(shape.path));
        let reply = harness.check(shape.method, &target, &page).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", shape.operation);
        assert_eq!(reply.json()["code"], "session.refused");
    }
    // The ordinary Casework route still refuses a source profile.
    let reply = harness
        .check(
            "GET",
            &format!("/check{PREFIX}/v1/review-policies"),
            &[
                ("cookie", session.as_str()),
                (SOURCE_PROFILE_HEADER, "proposal-reviewer"),
            ],
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    let reply = harness
        .check(
            "GET",
            &format!("/check{PREFIX}/v1/review-policies"),
            &[("cookie", session.as_str())],
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
}

// ---------------------------------------------------------------------------
// Test 16: no value reaches a log line.

#[tokio::test]
async fn no_log_line_carries_a_token_a_header_value_a_query_value_a_path_or_a_body() {
    captured_logs();
    let harness = Harness::with(Options {
        deadline: Duration::from_millis(300),
        ..Options::default()
    })
    .await;
    let cookie = harness.sign_in("staff");
    let tokens = [
        harness.token(&cookie, CASEWORK),
        harness.token(&cookie, PERSON),
    ];
    let decide = format!("/v1/review-tasks/{TASK}/decisions");
    // Sent.
    harness
        .run(harness.get(&cookie, "/v1/review-tasks?reference=query-sendmark"))
        .await;
    harness
        .run(
            harness
                .call(Some(&cookie), "POST", &decide)
                .header("idempotency-key", "header-sendmark")
                .body(Body::from(r#"{"note":"body-sendmark"}"#)),
        )
        .await;
    // Refused on the way in.
    for call in [
        harness.get(&cookie, "/v1/path-sendmark"),
        harness.get(&cookie, "/v1/review-tasks?unknown=query-sendmark"),
        harness
            .get(&cookie, "/v1/review-tasks")
            .header("authorization", "Bearer header-sendmark"),
        harness
            .get(&cookie, "/v1/review-tasks")
            .header("traceparent", "header-sendmark"),
        harness
            .call(Some(&cookie), "POST", &decide)
            .replace("content-type", "text/header-sendmark"),
        harness.call(Some(&cookie), "POST", &decide).body(stalled()),
    ] {
        harness.run(call).await;
    }
    // Refused on the way out.
    harness.casework.answer(Answer {
        body: format!(r#"{{"seen":"{}","mark":"body-sendmark"}}"#, tokens[0]).into_bytes(),
        ..Answer::default()
    });
    harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    harness.casework.answer(Answer {
        headers: vec![("content-type".to_owned(), "text/header-sendmark".to_owned())],
        ..Answer::default()
    });
    harness.run(harness.get(&cookie, "/v1/review-tasks")).await;
    harness.casework.answer(Answer {
        delay: Duration::from_secs(2),
        ..Answer::default()
    });
    harness.run(harness.get(&cookie, "/v1/review-tasks")).await;

    let everything = captured_logs();
    // No line in the whole process carries a token or the cookie, the HTTP
    // libraries' included.
    for secret in [cookie.as_str(), tokens[0].as_str(), tokens[1].as_str()] {
        assert!(!everything.contains(secret), "a log line carries a secret");
    }
    // The service's own lines, the ones the binary emits, carry no value at
    // all from the request, the session or the answer.
    let own: Vec<&str> = everything
        .lines()
        .filter(|line| line.contains("registry_session::"))
        .collect();
    let text = own.join("\n");
    assert!(text.contains("session sender"), "the sender logs each call");
    assert!(
        text.contains("sender.token-echo"),
        "an echo is logged by name"
    );
    for value in [
        "sendmark",
        TASK,
        PEER_BASE,
        "review-tasks",
        "proposal-reviewer",
        "127.0.0.1",
    ] {
        assert!(!text.contains(value), "a log line carries {value}");
    }
}
