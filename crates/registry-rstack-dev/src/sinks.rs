// SPDX-License-Identifier: Apache-2.0
//! The mock HTTP gateway a run connects every Messaging `http` provider to.
//! It speaks the JSON shape of the example provider under
//! `products/messaging/examples/providers/mock`: a send is a `POST` under
//! `/<provider id>/v1/`, answered with `{"id": ..., "status": "queued"}`, and
//! shortly after the gateway posts a signed `{"id": ..., "status": "delivered"}`
//! report to the runtime's callback route for that provider. A repeat carrying
//! the same `Idempotency-Key` is answered with the first id and reported once.
//!
//! The gateway keeps the sends it took, in memory, and serves them at
//! `GET /sent` so a developer can look at what Messaging sent. It listens on
//! loopback only and holds synthetic development data. It stops with the run.

use super::hook_deliveries::{Handover, HookDeliveries};
use anyhow::{ensure, Context, Result};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use registry_platform_crypto::{
    delivery_signature::DeliveryKeys,
    mac::{constant_time_eq, hmac_sha256},
};
use registry_platform_hooks::receiver::{verify_hook_delivery, DeliveryFreshness, HookDelivery};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    net::{Ipv4Addr, TcpListener},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, SystemTime},
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// The header the gateway signs its delivery reports in, hex encoded.
pub(super) const SIGNATURE_HEADER: &str = "x-gateway-signature";
/// How many of the latest sends the gateway keeps for `GET /sent`.
const KEPT_SENDS: usize = 1000;
const HOOK_BODY_LIMIT: usize = 64 * 1024;
/// The largest event Coordinator's intake takes, so an oversized one is
/// refused there with its own problem.
const FORWARDED_BODY_LIMIT: usize = 1024 * 1024 + 1;
/// How many distinct idempotency keys the gateway remembers.
const REMEMBERED_KEYS: usize = 100_000;
/// How long after a send the gateway posts its delivery report.
const CALLBACK_DELAY: Duration = Duration::from_millis(250);
/// How many times a delivery report is offered before the gateway gives up,
/// one second apart.
const CALLBACK_ATTEMPTS: u32 = 5;
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// What the gateway needs to run.
pub(super) struct GatewaySettings {
    /// The `http` provider ids the run connects to the gateway; a send under
    /// any other path segment is refused.
    pub(super) providers: BTreeSet<String>,
    pub(super) token: Zeroizing<String>,
    pub(super) callback_key: Zeroizing<Vec<u8>>,
    /// The runtime's origin, such as `http://127.0.0.1:8107`.
    pub(super) runtime_origin: String,
    pub(super) response_latency: Duration,
}

struct Gateway {
    settings: GatewaySettings,
    sent: Mutex<VecDeque<Value>>,
    keys: Mutex<HashMap<String, String>>,
    client: reqwest::Client,
}

/// A running gateway. Dropping it stops the server and joins its thread.
pub(super) struct GatewayServer {
    /// The gateway's origin, such as `http://127.0.0.1:41233`.
    pub(super) origin: String,
    /// Opens a hook receiver's way to the Coordinator.
    open: Option<tokio::sync::watch::Sender<bool>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for GatewayServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl GatewayServer {
    /// The address a developer reads the gateway's sent messages at.
    pub(super) fn sent_url(&self) -> String {
        format!("{}/sent", self.origin)
    }

    pub(super) fn start(settings: GatewaySettings) -> Result<Self> {
        let client = registry_platform_httputil::try_reqwest_client_builder()?
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?;
        let gateway = Arc::new(Gateway {
            settings,
            sent: Mutex::new(VecDeque::new()),
            keys: Mutex::new(HashMap::new()),
            client,
        });
        let router = Router::new()
            .route("/sent", get(list))
            .route("/{provider}/v1/{*path}", post(send))
            .with_state(gateway);
        Self::start_router(router, "rstack-dev-mock-gateway")
    }

    /// The receiver of a BReg's hook deliveries on `listener`. It passes the
    /// deliveries of each destination in `forwards` on to the Coordinator
    /// trigger URL given there, and captures those sent to a captured address.
    /// See [`hook_path`]. Those it passes on wait until [`Self::open`]. A
    /// project that keeps its deliveries names in `kept` the record of the
    /// triggers they went to.
    pub(super) fn start_hooks(
        listener: TcpListener,
        forwards: BTreeMap<String, String>,
        kept: Option<&std::path::Path>,
    ) -> Result<Self> {
        let handed = kept.map(HookDeliveries::open).transpose()?.map(Mutex::new);
        let (open, opened) = tokio::sync::watch::channel(false);
        let client = registry_platform_httputil::try_reqwest_client_builder()?
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?;
        let router = Router::new()
            .route("/events/{destination}", post(receive_hook))
            .route("/captured/{destination}", post(capture_hook))
            .route("/received", get(list_hooks))
            .layer(DefaultBodyLimit::max(FORWARDED_BODY_LIMIT))
            .with_state(Arc::new(Hooks {
                forwards,
                handed,
                opened,
                client,
                deliveries: Mutex::new(VecDeque::new()),
            }));
        let mut server = Self::start_router_on(listener, router, "rstack-dev-hook-receiver")?;
        server.open = Some(open);
        Ok(server)
    }

    /// Lets the deliveries bound to a Coordinator trigger through, once that
    /// Coordinator answers.
    pub(super) fn open(&self) {
        if let Some(open) = &self.open {
            open.send_replace(true);
        }
    }

    pub(super) fn start_signed_hooks(keys: BTreeMap<String, DeliveryKeys>) -> Result<Self> {
        let router = Router::new()
            .route("/events/{destination}", post(receive_signed_hook))
            .route("/received", get(list_signed_hooks))
            .layer(DefaultBodyLimit::max(HOOK_BODY_LIMIT))
            .with_state(Arc::new(SignedHooks {
                keys,
                deliveries: Mutex::new(VecDeque::new()),
            }));
        Self::start_router(router, "rstack-dev-signed-hook-sink")
    }

    fn start_router(router: Router, name: &str) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("cannot reserve a loopback port for the HTTP sink")?;
        Self::start_router_on(listener, router, name)
    }

    fn start_router_on(listener: TcpListener, router: Router, name: &str) -> Result<Self> {
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready_tx.send(Err(error.to_string()));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let listener = match tokio::net::TcpListener::from_std(listener) {
                        Ok(listener) => listener,
                        Err(error) => {
                            let _ = ready_tx.send(Err(error.to_string()));
                            return;
                        }
                    };
                    if ready_tx.send(Ok(())).is_err() {
                        return;
                    }
                    let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
                    let server = async move {
                        if let Err(error) = axum::serve(listener, router)
                            .with_graceful_shutdown(async move {
                                let _ = drain_rx.await;
                            })
                            .await
                        {
                            eprintln!("the development HTTP sink stopped: {error}");
                        }
                    };
                    tokio::pin!(server);
                    tokio::select! {
                        () = &mut server => return,
                        _ = shutdown_rx => {}
                    }
                    let _ = drain_tx.send(());
                    let _ = tokio::time::timeout(SHUTDOWN_GRACE, server).await;
                });
                runtime.shutdown_timeout(SHUTDOWN_GRACE);
            })?;
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let _ = thread.join();
                anyhow::bail!("cannot start the development HTTP sink: {error}");
            }
            Err(error) => {
                let _ = shutdown_tx.send(());
                let _ = thread.join();
                anyhow::bail!("the development HTTP sink did not initialize: {error}");
            }
        }
        ensure!(
            address.ip().is_loopback(),
            "the development HTTP sink must bind loopback"
        );
        Ok(Self {
            origin: format!("http://{address}"),
            open: None,
            shutdown: Some(shutdown_tx),
            thread: Some(thread),
        })
    }
}

struct Hooks {
    /// The Coordinator trigger URL each bound destination's deliveries go to.
    forwards: BTreeMap<String, String>,
    handed: Option<Mutex<HookDeliveries>>,
    opened: tokio::sync::watch::Receiver<bool>,
    client: reqwest::Client,
    deliveries: Mutex<VecDeque<Value>>,
}

struct SignedHooks {
    keys: BTreeMap<String, DeliveryKeys>,
    deliveries: Mutex<VecDeque<Value>>,
}

async fn receive_signed_hook(
    State(sink): State<Arc<SignedHooks>>,
    Path(destination): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let Some(keys) = sink.keys.get(&destination) else {
        return StatusCode::NOT_FOUND;
    };
    if [
        "authorization",
        "registry-source-authorization",
        "proxy-authorization",
        "cookie",
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
        || verify_hook_delivery(
            HookDelivery {
                headers: headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_bytes())),
                body: &body,
                keys,
            },
            DeliveryFreshness::default_at(SystemTime::now()),
        )
        .is_err()
    {
        return StatusCode::FORBIDDEN;
    }
    record_hook(&sink.deliveries, headers, body);
    StatusCode::NO_CONTENT
}

async fn list_signed_hooks(State(sink): State<Arc<SignedHooks>>) -> Json<Value> {
    Json(json!(*sink
        .deliveries
        .lock()
        .expect("signed hook sink lock")))
}

/// The receiver's path for a destination. BReg refuses to start while it keeps
/// an event for a path the run no longer writes, so an event kept for a trigger
/// is not captured when the destination has lost that trigger.
pub(super) fn hook_path(destination: &str, feeds_trigger: bool) -> String {
    let route = if feeds_trigger { "events" } else { "captured" };
    format!("/{route}/{destination}")
}

async fn receive_hook(
    State(hooks): State<Arc<Hooks>>,
    Path(destination): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match hooks.forwards.get(&destination) {
        Some(url) => forward_hook(&hooks, &destination, url, headers, body).await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn capture_hook(
    State(hooks): State<Arc<Hooks>>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if body.len() > HOOK_BODY_LIMIT {
        return StatusCode::PAYLOAD_TOO_LARGE;
    }
    record_hook(&hooks.deliveries, headers, body);
    StatusCode::NO_CONTENT
}

/// Passes a delivery on with its bytes and signature headers unchanged, so
/// Coordinator verifies what BReg signed, and answers what Coordinator did.
/// BReg retries whatever this does not deliver, under the same event ID. An
/// event that an earlier trigger took, or may have taken, goes to no other.
async fn forward_hook(
    hooks: &Hooks,
    destination: &str,
    url: &str,
    mut headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut opened = hooks.opened.clone();
    if opened.wait_for(|opened| *opened).await.is_err() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let trigger =
        reqwest::Url::parse(url).map_or_else(|_| url.to_owned(), |url| url.path().to_owned());
    // Coordinator refuses an event without a UUID, so it starts nothing.
    let event = headers
        .get("webhook-id")
        .and_then(|id| Uuid::parse_str(id.to_str().ok()?).ok());
    let handed = hooks.handed.as_ref().zip(event);
    let mut first = false;
    if let Some((handed, event)) = handed {
        let handover = handed.lock().expect("hook delivery record lock").hand_over(
            destination,
            event,
            &trigger,
        );
        match handover {
            Ok(Handover::Send { first: unseen }) => first = unseen,
            Ok(Handover::AlreadyTaken) => return StatusCode::NO_CONTENT.into_response(),
            Ok(Handover::MayBeTaken(earlier)) => {
                eprintln!(
                    "hook delivery {event} of {destination} may have started a run through {earlier}, so it does not go to {trigger}. Restore the earlier trigger name to deliver it."
                );
                return refusal(StatusCode::CONFLICT, "hook.delivery.earlier-trigger");
            }
            Err(error) => return unrecorded(&error),
        }
    }
    for name in [
        header::HOST,
        header::CONTENT_LENGTH,
        header::CONNECTION,
        header::TRANSFER_ENCODING,
    ] {
        headers.remove(name);
    }
    let sent = hooks.client.post(url).headers(headers).body(body).send();
    let answer = sent.await;
    if let Some((handed, event)) = handed {
        let mut handed = handed.lock().expect("hook delivery record lock");
        let recorded = match &answer {
            Ok(answer) if answer.status().is_success() => {
                handed.accepted(destination, event, &trigger)
            }
            // A conflict means the trigger holds a run for this event, and an
            // earlier attempt may have started one whatever this one says.
            Ok(answer)
                if first
                    && answer.status().is_client_error()
                    && answer.status() != StatusCode::CONFLICT =>
            {
                handed.released(destination, event, &trigger)
            }
            Err(error) if first && error.is_connect() => {
                handed.released(destination, event, &trigger)
            }
            _ => Ok(()),
        };
        if let Err(error) = recorded {
            return unrecorded(&error);
        }
    }
    let Ok(answer) = answer else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let status = answer.status();
    let content_type = answer.headers().get(header::CONTENT_TYPE).cloned();
    let Ok(body) = answer.bytes().await else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let mut response = (status, body).into_response();
    response.headers_mut().remove(header::CONTENT_TYPE);
    if let Some(content_type) = content_type {
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, content_type);
    }
    response
}

fn record_hook(deliveries: &Mutex<VecDeque<Value>>, headers: HeaderMap, body: Bytes) {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let headers: Vec<_> = headers
        .iter()
        .map(|(name, value)| {
            let value = match value.to_str() {
                Ok(text) => json!(text),
                Err(_) => json!({"base64": STANDARD.encode(value.as_bytes())}),
            };
            json!({"name": name.as_str(), "value": value})
        })
        .collect();
    let mut deliveries = deliveries.lock().expect("hook sink lock");
    if deliveries.len() == KEPT_SENDS {
        deliveries.pop_front();
    }
    deliveries.push_back(json!({
        "headers": headers,
        "body": String::from_utf8(body.to_vec()).map_or_else(
            |invalid| json!({"base64": STANDARD.encode(invalid.as_bytes())}),
            |text| json!(text),
        ),
    }));
}

/// Without its record a delivery could start a second run later, so BReg keeps
/// it.
fn unrecorded(error: &anyhow::Error) -> Response {
    eprintln!("cannot record a hook delivery: {error:#}");
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

async fn list_hooks(State(hooks): State<Arc<Hooks>>) -> Json<Value> {
    Json(json!(*hooks.deliveries.lock().expect("hook sink lock")))
}

/// `GET /sent`: the latest sends the gateway took, oldest first.
async fn list(State(gateway): State<Arc<Gateway>>) -> Json<Value> {
    let sent = gateway.sent.lock().expect("the gateway's sent list");
    Json(json!({"sent": sent.iter().collect::<Vec<_>>()}))
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    let expected = format!("Bearer {token}");
    headers
        .get(header::AUTHORIZATION)
        .is_some_and(|value| constant_time_eq(value.as_bytes(), expected.as_bytes()))
}

fn refusal(status: StatusCode, reason: &str) -> Response {
    (status, Json(json!({"error": {"reason": reason}}))).into_response()
}

async fn send(
    State(gateway): State<Arc<Gateway>>,
    Path((provider, _path)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !authorized(&headers, &gateway.settings.token) {
        return refusal(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if !gateway.settings.providers.contains(&provider) {
        return refusal(StatusCode::NOT_FOUND, "unknown-provider");
    }
    tokio::time::sleep(gateway.settings.response_latency).await;
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let (id, first) = {
        let mut keys = gateway.keys.lock().expect("the gateway's key map");
        match key.as_ref().and_then(|key| keys.get(key)) {
            Some(id) => (id.clone(), false),
            None => {
                let id = format!("mock-{}", uuid::Uuid::new_v4().simple());
                if let Some(key) = &key {
                    if keys.len() >= REMEMBERED_KEYS {
                        keys.clear();
                    }
                    keys.insert(key.clone(), id.clone());
                }
                (id, true)
            }
        }
    };
    if first {
        let body = serde_json::from_slice::<Value>(&body)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()));
        let mut sent = gateway.sent.lock().expect("the gateway's sent list");
        if sent.len() >= KEPT_SENDS {
            sent.pop_front();
        }
        sent.push_back(json!({
            "id": id, "provider": provider, "idempotencyKey": key, "body": body,
        }));
        drop(sent);
        tokio::spawn(report(Arc::clone(&gateway), provider, id.clone()));
    }
    Json(json!({"id": id, "status": "queued"})).into_response()
}

/// The signature the runtime's `hmac-sha256-body` verifier checks, hex
/// encoded.
fn signature(key: &[u8], body: &[u8]) -> String {
    use std::fmt::Write as _;
    hmac_sha256(key, body)
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// Post one signed delivery report, retrying while the runtime cannot take
/// it yet. A report the runtime refuses is logged on the supervisor's log.
async fn report(gateway: Arc<Gateway>, provider: String, id: String) {
    tokio::time::sleep(CALLBACK_DELAY).await;
    let body = serde_json::to_vec(&json!({"id": id, "status": "delivered"}))
        .expect("a delivery report serializes");
    let tag = signature(&gateway.settings.callback_key, &body);
    let url = format!(
        "{}/v1/provider-callbacks/{provider}",
        gateway.settings.runtime_origin
    );
    let mut last = None;
    for attempt in 0..CALLBACK_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        match gateway
            .client
            .post(&url)
            .header("content-type", "application/json")
            .header(SIGNATURE_HEADER, &tag)
            .body(body.clone())
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => return,
            Ok(response) if response.status().is_client_error() => {
                last = Some(response.status().as_u16());
                break;
            }
            Ok(response) => last = Some(response.status().as_u16()),
            Err(_) => last = None,
        }
    }
    eprintln!(
        "the development mock gateway's delivery report for provider {provider} was not taken (status {last:?})"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::IntoFuture;

    struct Received {
        signature: String,
        body: Vec<u8>,
        provider: String,
    }

    /// A stand-in for the Messaging runtime's callback route.
    fn runtime_stub() -> (String, mpsc::Receiver<Received>, thread::JoinHandle<()>) {
        let (sender, receiver) = mpsc::channel();
        let sender = Arc::new(Mutex::new(sender));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let router = Router::new().route(
                    "/v1/provider-callbacks/{provider}",
                    post(
                        move |Path(provider): Path<String>, headers: HeaderMap, body: Bytes| {
                            let sender = Arc::clone(&sender);
                            async move {
                                let _ = sender.lock().unwrap().send(Received {
                                    signature: headers[SIGNATURE_HEADER]
                                        .to_str()
                                        .unwrap()
                                        .to_owned(),
                                    body: body.to_vec(),
                                    provider,
                                });
                                StatusCode::ACCEPTED
                            }
                        },
                    ),
                );
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    axum::serve(listener, router).into_future(),
                )
                .await;
            });
        });
        (origin, receiver, thread)
    }

    fn gateway(origin: &str) -> GatewayServer {
        GatewayServer::start(GatewaySettings {
            providers: BTreeSet::from(["sms-gateway".to_owned()]),
            token: Zeroizing::new("gateway-token".to_owned()),
            callback_key: Zeroizing::new(b"callback-key".to_vec()),
            runtime_origin: origin.to_owned(),
            response_latency: Duration::ZERO,
        })
        .unwrap()
    }

    /// Run one request to completion on a throwaway runtime.
    fn call(request: impl FnOnce(&reqwest::Client) -> reqwest::RequestBuilder) -> (u16, Value) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let client = registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .build()
                .unwrap();
            let response = request(&client).send().await.unwrap();
            let status = response.status().as_u16();
            let body = response.json().await.unwrap_or(Value::Null);
            (status, body)
        })
    }

    #[test]
    fn a_send_is_recorded_queued_and_reported_once_per_idempotency_key() {
        let (origin, reports, _runtime) = runtime_stub();
        let gateway = gateway(&origin);
        let url = format!("{}/sms-gateway/v1/messages", gateway.origin);
        let post = |key: &str| {
            call(|client| {
                client
                    .post(&url)
                    .bearer_auth("gateway-token")
                    .header("idempotency-key", key)
                    .json(&json!({"to": "+15555550100", "text": "hello"}))
            })
            .1
        };

        let first = post("key-1");
        let repeat = post("key-1");
        let other = post("key-2");

        assert_eq!(first["status"], "queued");
        assert_eq!(first["id"], repeat["id"]);
        assert_ne!(first["id"], other["id"]);
        let (_, sent) = call(|client| client.get(gateway.sent_url()));
        let sent = sent["sent"].as_array().unwrap();
        assert_eq!(sent.len(), 2, "a repeat is not a second send: {sent:?}");
        assert_eq!(sent[0]["id"], first["id"]);
        assert_eq!(sent[0]["provider"], "sms-gateway");
        assert_eq!(sent[0]["body"]["text"], "hello");

        let report = reports.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(report.provider, "sms-gateway");
        assert_eq!(report.signature, signature(b"callback-key", &report.body));
        let body: Value = serde_json::from_slice(&report.body).unwrap();
        assert_eq!(body["status"], "delivered");
    }

    #[test]
    fn a_send_without_the_token_or_for_another_provider_is_refused_and_not_recorded() {
        let gateway = gateway("http://127.0.0.1:9");
        let base = &gateway.origin;

        let (unauthorized, _) = call(|client| {
            client
                .post(format!("{base}/sms-gateway/v1/messages"))
                .body("{}")
        });
        let (unknown, _) = call(|client| {
            client
                .post(format!("{base}/other/v1/messages"))
                .bearer_auth("gateway-token")
                .body("{}")
        });

        assert_eq!(unauthorized, 401);
        assert_eq!(unknown, 404);
        let (_, sent) = call(|client| client.get(gateway.sent_url()));
        assert_eq!(sent["sent"], json!([]));
    }

    fn hook_receiver(forwards: BTreeMap<String, String>) -> GatewayServer {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        GatewayServer::start_hooks(listener, forwards, None).unwrap()
    }

    type Taken = Arc<Mutex<Vec<(HeaderMap, Bytes)>>>;

    /// A stand-in for Coordinator's event route: the deliveries it took, and
    /// a refusal for any body that is not `accepted`.
    fn coordinator_stub() -> (GatewayServer, Taken) {
        let taken = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&taken);
        let router = Router::new().route(
            "/v1/events/notices/submitted",
            post(move |headers: HeaderMap, body: Bytes| {
                let accepted = body == "{\"b\":1, \"a\":2}";
                seen.lock().unwrap().push((headers, body));
                async move {
                    if accepted {
                        StatusCode::NO_CONTENT.into_response()
                    } else {
                        refusal(StatusCode::CONFLICT, "event.conflict")
                    }
                }
            }),
        );
        let server = GatewayServer::start_router(router, "coordinator-stub").unwrap();
        (server, taken)
    }

    #[test]
    fn a_bound_delivery_waits_for_the_coordinator_and_reaches_it_unchanged() {
        const BODY: &str = "{\"b\":1, \"a\":2}";
        let (coordinator, taken) = coordinator_stub();
        let receiver = hook_receiver(BTreeMap::from([(
            "applications".to_owned(),
            format!("{}/v1/events/notices/submitted", coordinator.origin),
        )]));
        let url = format!("{}/events/applications", receiver.origin);
        let deliver = |url: String, body: &'static str| {
            call(move |client| {
                client
                    .post(url)
                    .header("content-type", "application/json")
                    .header("webhook-id", "event-1")
                    .header("webhook-timestamp", "1766390400")
                    .header("webhook-signature", "v1,c2lnbmVk")
                    .body(body)
            })
        };
        let held = thread::spawn({
            let url = url.clone();
            move || deliver(url, BODY)
        });
        // A captured delivery passes meanwhile, and nothing reaches the
        // Coordinator before it is ready.
        let (status, _) = deliver(format!("{}/captured/audit", receiver.origin), "other");
        assert_eq!(status, 204);
        thread::sleep(Duration::from_millis(200));
        assert!(!held.is_finished());
        assert!(taken.lock().unwrap().is_empty());

        receiver.open();
        assert_eq!(held.join().unwrap().0, 204);
        {
            let taken = taken.lock().unwrap();
            let [(headers, body)] = taken.as_slice() else {
                panic!("the held delivery is passed on once: {taken:?}");
            };
            assert_eq!(body, BODY);
            for (name, value) in [
                ("content-type", "application/json"),
                ("webhook-id", "event-1"),
                ("webhook-timestamp", "1766390400"),
                ("webhook-signature", "v1,c2lnbmVk"),
            ] {
                assert_eq!(headers[name], value, "{name}");
            }
        }
        // BReg reads the Coordinator's own refusal.
        let (status, problem) = deliver(url.clone(), "conflicting");
        assert_eq!(status, 409);
        assert_eq!(problem["error"]["reason"], "event.conflict");
        let (_, received) = call(|client| client.get(format!("{}/received", receiver.origin)));
        assert_eq!(received.as_array().unwrap().len(), 1, "{received}");
        assert_eq!(received[0]["body"], "other");

        // A Coordinator that is gone leaves the retry to BReg.
        drop(coordinator);
        assert_eq!(deliver(url, BODY).0, 502);
    }

    /// Coordinator recognises a repeated event under the trigger that took it,
    /// so an event must never reach a second trigger after a rename.
    #[test]
    fn an_event_never_reaches_a_second_trigger_after_a_rename() {
        const EVENT: &str = "0d4f4d0e-2f0a-4a57-9a51-6f1c1f6f0a01";
        // A Coordinator that answers under /took, refuses under /refused, and
        // takes the event but loses its answer under /lost.
        let taken = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&taken);
        let router = Router::new().route(
            "/{case}/{trigger}",
            post(
                move |Path((case, trigger)): Path<(String, String)>| async move {
                    seen.lock().unwrap().push(trigger.clone());
                    match (case.as_str(), trigger.as_str()) {
                        ("refused", "before") => StatusCode::UNAUTHORIZED,
                        ("lost", "before") => StatusCode::SERVICE_UNAVAILABLE,
                        _ => StatusCode::NO_CONTENT,
                    }
                },
            ),
        );
        let coordinator = GatewayServer::start_router(router, "coordinator-stub").unwrap();
        let unreachable = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let refused_origin = format!("http://{}", unreachable.local_addr().unwrap());
        drop(unreachable);

        // One client for all of them: building it costs far more than a send.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();

        for (case, first, renamed, reached) in [
            // It took the event and BReg missed the answer: BReg is told so.
            ("took", 204, 204, vec!["before"]),
            // Nobody knows whether it took the event: BReg keeps it.
            ("lost", 503, 409, vec!["before"]),
            // It did not take the event, so the renamed trigger may.
            ("refused", 401, 204, vec!["before", "after"]),
            ("unsent", 502, 204, vec!["after"]),
        ] {
            let kept = tempfile::tempdir().unwrap();
            let kept = kept.path().join("breg-hook-deliveries.jsonl");
            taken.lock().unwrap().clear();
            let deliver = |trigger: &str| {
                let origin = if case == "unsent" && trigger == "before" {
                    &refused_origin
                } else {
                    &coordinator.origin
                };
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let forwards = BTreeMap::from([(
                    "applications".to_owned(),
                    format!("{origin}/{case}/{trigger}"),
                )]);
                let receiver = GatewayServer::start_hooks(listener, forwards, Some(&kept)).unwrap();
                receiver.open();
                let request = client
                    .post(format!("{}/events/applications", receiver.origin))
                    .header("webhook-id", EVENT)
                    .body("{}");
                runtime.block_on(request.send()).unwrap().status().as_u16()
            };
            assert_eq!(deliver("before"), first, "{case}");
            assert_eq!(deliver("after"), renamed, "{case} after the rename");
            assert_eq!(*taken.lock().unwrap(), reached, "{case}");
            if case == "lost" {
                // Restoring the name lets Coordinator recognise the event.
                assert_eq!(deliver("before"), 503);
                assert_eq!(*taken.lock().unwrap(), ["before", "before"]);
            }
        }
    }

    /// BReg counts an answered event as delivered, so one that was kept for a
    /// trigger is never captured once that trigger is gone.
    #[test]
    fn an_event_kept_for_a_trigger_is_never_captured() {
        const EVENT: &str = "00000000-0000-4000-8000-000000000001";
        for state in [None, Some("sent"), Some("accepted")] {
            let kept = tempfile::tempdir().unwrap();
            let kept = kept.path().join("breg-hook-deliveries.jsonl");
            if let Some(state) = state {
                let entry = json!({"destination": "applications", "event": EVENT, "state": state,
                    "trigger": "/v1/events/notices/submitted", "at": 4_000_000_000_u64});
                std::fs::write(&kept, format!("{entry}\n")).unwrap();
            }
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let sink = GatewayServer::start_hooks(listener, BTreeMap::new(), Some(&kept)).unwrap();
            sink.open();
            let (status, _) = call(|client| {
                client
                    .post(format!("{}/events/applications", sink.origin))
                    .header("webhook-id", EVENT)
                    .body("{}")
            });
            assert_eq!(status, 404, "{state:?}");
            let (_, received) = call(|client| client.get(format!("{}/received", sink.origin)));
            assert_eq!(received, json!([]), "{state:?}");
        }
    }

    #[test]
    fn hook_sink_refuses_oversized_deliveries() {
        let sink = hook_receiver(BTreeMap::new());
        let (status, _) = call(|client| {
            client
                .post(format!("{}/captured/audit", sink.origin))
                .body(vec![b'a'; 65_537])
        });
        assert_eq!(status, 413);
        let (_, received) = call(|client| client.get(format!("{}/received", sink.origin)));
        assert_eq!(received, json!([]));
    }

    #[test]
    fn hook_sink_keeps_the_last_thousand_deliveries() {
        let sink = hook_receiver(BTreeMap::new());
        // One client for all of them: building it costs far more than a send.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let client = registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .build()
                .unwrap();
            for index in 0..=1000 {
                let response = client
                    .post(format!("{}/captured/audit", sink.origin))
                    .header("x-delivery-number", index.to_string())
                    .body(format!("body {index}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 204);
            }
        });
        let (status, received) = call(|client| client.get(format!("{}/received", sink.origin)));
        assert_eq!(status, 200);
        let deliveries = received.as_array().unwrap();
        assert_eq!(deliveries.len(), 1000);
        assert_eq!(deliveries[0]["body"], "body 1");
        assert_eq!(deliveries[999]["body"], "body 1000");
        assert!(deliveries[999]["headers"]
            .as_array()
            .unwrap()
            .contains(&json!({"name": "x-delivery-number", "value": "1000"})));
    }

    #[test]
    fn signed_hook_capture_checks_destination_signature_and_headers() {
        use registry_platform_crypto::delivery_signature::{sign, DeliveryKey, DeliveryKeys};
        use std::{collections::BTreeMap, time::SystemTime};

        const ID: &str = "00000000-0000-4000-8000-000000000001";
        const BODY: &str = r#"{"causation":{"hop":0,"root":"00000000-0000-4000-8000-000000000001"},"data":{},"dataschema":"urn:example:schema","id":"00000000-0000-4000-8000-000000000001","source":"urn:example:source","subject":{"recordReference":"example/case/42","recordRevision":3},"time":"2026-08-30T00:00:00Z","type":"case-created"}"#;
        let keys = |byte| DeliveryKeys::new(DeliveryKey::new(&[byte; 32]).unwrap(), None).unwrap();
        let sink = GatewayServer::start_signed_hooks(BTreeMap::from([
            ("expected".to_owned(), keys(31)),
            ("other".to_owned(), keys(32)),
        ]))
        .unwrap();
        let timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let signature = sign(&keys(31), ID, timestamp, BODY.as_bytes()).unwrap();

        for (destination, credential, expected) in [
            ("other", false, 403),
            ("expected", true, 403),
            ("missing", false, 404),
            ("expected", false, 204),
        ] {
            let (status, _) = call(|client| {
                let request = client
                    .post(format!("{}/events/{destination}", sink.origin))
                    .header("content-type", "application/json")
                    .header("webhook-id", ID)
                    .header("webhook-timestamp", timestamp.to_string())
                    .header("webhook-signature", &signature)
                    .body(BODY);
                if credential {
                    request.bearer_auth("synthetic-canary")
                } else {
                    request
                }
            });
            assert_eq!(status, expected, "{destination}");
        }
        let (status, received) = call(|client| client.get(format!("{}/received", sink.origin)));
        assert_eq!(status, 200);
        assert_eq!(received.as_array().unwrap().len(), 1);
        assert_eq!(received[0]["body"], BODY);
        assert!(!received.to_string().contains("synthetic-canary"));
    }

    #[test]
    fn dropping_the_gateway_stops_its_listener() {
        let gateway = gateway("http://127.0.0.1:9");
        let address = gateway.origin.trim_start_matches("http://").to_owned();
        assert!(std::net::TcpStream::connect(&address).is_ok());

        drop(gateway);

        assert!(std::net::TcpStream::connect(&address).is_err());
    }
}
