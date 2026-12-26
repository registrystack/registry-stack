// SPDX-License-Identifier: Apache-2.0
//! Synthetic loopback HTTP services (district selection, stop assessment,
//! transport journey arrangements) and the fault-injection loopback proxy
//! placed in front of real Casework.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    extract::{Query, State},
    http::{
        header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING},
        HeaderMap, Method, StatusCode, Uri,
    },
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde_json::{json, Value};
use tokio::{
    sync::{watch, Notify},
    task::JoinHandle,
};
use uuid::Uuid;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JourneyFixture {
    pub route: String,
    pub stop: String,
    pub plan_revision: String,
    pub plan_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectionFixture {
    pub state: String,
    pub journey: Option<JourneyFixture>,
    pub private_canary: String,
}

impl SelectionFixture {
    pub fn selected(
        route: &str,
        stop: &str,
        plan_revision: &str,
        plan_digest: &str,
        private_canary: &str,
    ) -> Self {
        Self {
            state: "selected".to_owned(),
            journey: Some(JourneyFixture {
                route: route.to_owned(),
                stop: stop.to_owned(),
                plan_revision: plan_revision.to_owned(),
                plan_digest: plan_digest.to_owned(),
            }),
            private_canary: private_canary.to_owned(),
        }
    }

    pub fn incomplete(private_canary: &str) -> Self {
        Self {
            state: "incomplete".to_owned(),
            journey: None,
            private_canary: private_canary.to_owned(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedArrangementCall {
    pub query: BTreeMap<String, String>,
    pub returned_state: String,
}

#[derive(Default)]
struct ServicesState {
    selections: Mutex<BTreeMap<String, SelectionFixture>>,
    assessments_by_plan: Mutex<BTreeMap<(String, String, String), VecDeque<String>>>,
    arrangements_by_plan: Mutex<BTreeMap<(String, String, String), String>>,
    selection_queries: Mutex<Vec<BTreeMap<String, String>>>,
    assessment_queries: Mutex<Vec<BTreeMap<String, String>>>,
    arrangement_calls: Mutex<Vec<RecordedArrangementCall>>,
}

pub struct OfficeAnswerServices {
    pub origin: String,
    state: Arc<ServicesState>,
    server: JoinHandle<()>,
}

impl OfficeAnswerServices {
    pub async fn start() -> Self {
        let state = Arc::new(ServicesState::default());
        let app = Router::new()
            .route("/applications/selection", get(handle_selection))
            .route("/stops/assessment", get(handle_assessment))
            .route("/journeys/arrangements", get(handle_arrangements))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener for OfficeAnswerServices");
        let addr = listener
            .local_addr()
            .expect("read loopback addr for OfficeAnswerServices");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve OfficeAnswerServices");
        });
        Self {
            origin: format!("http://{addr}"),
            state,
            server,
        }
    }

    pub fn set_application(
        &self,
        application: &str,
        selection: SelectionFixture,
        assessment_finding: &str,
        arrangement_state: &str,
    ) {
        self.set_application_with_assessment_sequence(
            application,
            selection,
            &[assessment_finding],
            arrangement_state,
        );
    }

    pub fn set_incomplete_application(&self, application: &str, private_canary: &str) {
        self.state
            .selections
            .lock()
            .expect("lock selections")
            .insert(
                application.to_owned(),
                SelectionFixture::incomplete(private_canary),
            );
    }

    pub fn set_assessment_sequence(
        &self,
        route: &str,
        stop: &str,
        plan_revision: &str,
        assessment_findings: &[&str],
    ) {
        assert!(
            !assessment_findings.is_empty(),
            "assessment_findings must contain at least one response"
        );
        let queue: VecDeque<String> = assessment_findings
            .iter()
            .map(|finding| (*finding).to_owned())
            .collect();
        self.state
            .assessments_by_plan
            .lock()
            .expect("lock assessments_by_plan")
            .insert(
                (route.to_owned(), stop.to_owned(), plan_revision.to_owned()),
                queue,
            );
    }

    pub fn set_application_with_assessment_sequence(
        &self,
        application: &str,
        selection: SelectionFixture,
        assessment_findings: &[&str],
        arrangement_state: &str,
    ) {
        assert!(
            !assessment_findings.is_empty(),
            "assessment_findings must contain at least one response"
        );
        if let Some(journey) = &selection.journey {
            let plan_key = (
                journey.route.clone(),
                journey.stop.clone(),
                journey.plan_revision.clone(),
            );
            let queue: VecDeque<String> = assessment_findings
                .iter()
                .map(|finding| (*finding).to_owned())
                .collect();
            self.state
                .assessments_by_plan
                .lock()
                .expect("lock assessments_by_plan")
                .insert(plan_key.clone(), queue);
            self.state
                .arrangements_by_plan
                .lock()
                .expect("lock arrangements_by_plan")
                .insert(plan_key, arrangement_state.to_owned());
        }
        self.state
            .selections
            .lock()
            .expect("lock selections")
            .insert(application.to_owned(), selection);
    }

    pub fn recorded_selection_queries(&self) -> Vec<BTreeMap<String, String>> {
        self.state
            .selection_queries
            .lock()
            .expect("lock selection_queries")
            .clone()
    }

    pub fn recorded_assessment_queries(&self) -> Vec<BTreeMap<String, String>> {
        self.state
            .assessment_queries
            .lock()
            .expect("lock assessment_queries")
            .clone()
    }

    pub fn recorded_arrangement_calls(&self) -> Vec<RecordedArrangementCall> {
        self.state
            .arrangement_calls
            .lock()
            .expect("lock arrangement_calls")
            .clone()
    }
}

impl Drop for OfficeAnswerServices {
    fn drop(&mut self) {
        self.server.abort();
    }
}

pub(crate) fn extract_exact_query(
    pairs: Vec<(String, String)>,
    expected: &[&str],
) -> Result<BTreeMap<String, String>, Box<Response>> {
    let mut query = BTreeMap::new();
    for (key, value) in pairs {
        if !expected.contains(&key.as_str()) {
            return Err(Box::new(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "unexpected query parameter", "key": key })),
                )
                    .into_response(),
            ));
        }
        if query.insert(key.clone(), value).is_some() {
            return Err(Box::new(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "duplicate query parameter", "key": key })),
                )
                    .into_response(),
            ));
        }
    }
    for &required in expected {
        if !query.contains_key(required) {
            return Err(Box::new(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "missing required query parameter", "key": required })),
                )
                    .into_response(),
            ));
        }
    }
    Ok(query)
}

async fn handle_selection(
    State(state): State<Arc<ServicesState>>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let query = match extract_exact_query(pairs, &["application"]) {
        Ok(query) => query,
        Err(response) => return *response,
    };
    let application = query["application"].clone();
    state
        .selection_queries
        .lock()
        .expect("lock selection_queries")
        .push(query);

    let selection = state
        .selections
        .lock()
        .expect("lock selections")
        .get(&application)
        .cloned();
    let Some(selection) = selection else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "unknown application", "application": application})),
        )
            .into_response();
    };
    let mut body = json!({
        "application": application,
        "state": selection.state,
        "privateNote": selection.private_canary,
    });
    if let Some(journey) = selection.journey {
        body["journey"] = json!({
            "route": journey.route,
            "stop": journey.stop,
            "planRevision": journey.plan_revision,
            "planDigest": journey.plan_digest,
        });
    }
    (StatusCode::OK, Json(body)).into_response()
}

async fn handle_assessment(
    State(state): State<Arc<ServicesState>>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let query = match extract_exact_query(pairs, &["route", "stop", "planRevision"]) {
        Ok(query) => query,
        Err(response) => return *response,
    };
    let route = query["route"].clone();
    let stop = query["stop"].clone();
    let plan_revision = query["planRevision"].clone();

    state
        .assessment_queries
        .lock()
        .expect("lock assessment_queries")
        .push(query);

    let finding = {
        let mut guard = state
            .assessments_by_plan
            .lock()
            .expect("lock assessments_by_plan");
        guard
            .get_mut(&(route.clone(), stop.clone(), plan_revision.clone()))
            .and_then(|queue| {
                if queue.len() > 1 {
                    queue.pop_front()
                } else {
                    queue.front().cloned()
                }
            })
    };
    let Some(finding) = finding else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "unknown stop assessment", "route": route, "stop": stop})),
        )
            .into_response();
    };

    (
        StatusCode::OK,
        Json(json!({
            "route": route,
            "stop": stop,
            "planRevision": plan_revision,
            "finding": finding,
        })),
    )
        .into_response()
}

async fn handle_arrangements(
    State(state): State<Arc<ServicesState>>,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Response {
    let query = match extract_exact_query(pairs, &["route", "stop", "planRevision", "arrangement"])
    {
        Ok(query) => query,
        Err(response) => return *response,
    };
    let route = query["route"].clone();
    let stop = query["stop"].clone();
    let plan_revision = query["planRevision"].clone();
    let arrangement = query["arrangement"].clone();

    let arrangement_state = state
        .arrangements_by_plan
        .lock()
        .expect("lock arrangements_by_plan")
        .get(&(route.clone(), stop.clone(), plan_revision.clone()))
        .cloned();
    let Some(arrangement_state) = arrangement_state else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "unknown journey arrangement", "route": route, "stop": stop, "planRevision": plan_revision})),
        )
            .into_response();
    };

    let response = json!({
        "route": route,
        "stop": stop,
        "planRevision": plan_revision,
        "arrangement": arrangement,
        "state": arrangement_state,
    });
    let call = RecordedArrangementCall {
        query,
        returned_state: arrangement_state,
    };
    state
        .arrangement_calls
        .lock()
        .expect("lock arrangement_calls")
        .push(call);
    (StatusCode::OK, Json(response)).into_response()
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ResultTamper {
    #[default]
    None,
    WrongRequestId,
    WrongSubjectId,
    WrongSubjectVersion,
    WrongSubjectDigest,
    WrongPolicyId,
    WrongPolicyDigest,
    WrongSubmissionDigest,
    MissingStructuredAnswerField,
    InvalidArrangementEnum,
    WrongAnswerStatusApproved,
    WrongDecisionStatusAnswered,
    AnsweredMissingOutcome,
    UndeclaredOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedCaseworkCall {
    pub method: String,
    pub path: String,
    pub idempotency_key: Option<String>,
    pub caller: Option<[u8; 32]>,
    pub accepted_request: Option<Uuid>,
    pub body: Vec<u8>,
}

pub enum FirstCreateReply {
    GatewayError,
    AfterTimeout,
}

struct ProxyState {
    upstream_origin: String,
    client: reqwest::Client,
    recorded_calls: Mutex<Vec<RecordedCaseworkCall>>,
    next_create: Mutex<Option<FirstCreateReply>>,
    drop_next_cancel: AtomicBool,
    /// The request whose withdrawal waits here before Casework sees it.
    held_cancel: watch::Sender<Option<Uuid>>,
    cancel_arrived: Notify,
    dropped_create_tx: watch::Sender<Option<Uuid>>,
    // Retained so the watch channel never closes before a subscriber attaches.
    _dropped_create_rx: watch::Receiver<Option<Uuid>>,
    result_tamper: Mutex<ResultTamper>,
}

pub struct CaseworkProxy {
    pub origin: String,
    state: Arc<ProxyState>,
    server: JoinHandle<()>,
}

impl CaseworkProxy {
    pub async fn start(upstream_origin: String) -> Self {
        let client = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .build()
            .expect("build loopback proxy reqwest client");
        let (dropped_create_tx, dropped_create_rx) = watch::channel(None);
        let state = Arc::new(ProxyState {
            upstream_origin: upstream_origin.trim_end_matches('/').to_owned(),
            client,
            recorded_calls: Mutex::new(Vec::new()),
            next_create: Mutex::new(None),
            drop_next_cancel: AtomicBool::new(false),
            held_cancel: watch::channel(None).0,
            cancel_arrived: Notify::new(),
            dropped_create_tx,
            _dropped_create_rx: dropped_create_rx,
            result_tamper: Mutex::new(ResultTamper::None),
        });
        let app = Router::new()
            .fallback(proxy_request)
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener for CaseworkProxy");
        let addr = listener
            .local_addr()
            .expect("read loopback addr for CaseworkProxy");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve CaseworkProxy");
        });
        Self {
            origin: format!("http://{addr}"),
            state,
            server,
        }
    }

    pub fn first_create_reply(&self, reply: FirstCreateReply) {
        self.state.dropped_create_tx.send_replace(None);
        *self.state.next_create.lock().unwrap() = Some(reply);
    }

    /// Lose the reply to the next withdrawal after Casework has committed it.
    #[allow(dead_code)]
    pub fn arm_drop_next_cancel_response(&self) {
        self.state.drop_next_cancel.store(true, Ordering::SeqCst);
    }

    /// Keep the withdrawal of this request back, so that the office can act
    /// between its departure and its arrival.
    #[allow(dead_code)]
    pub fn hold_withdrawal(&self, request: Uuid) {
        self.state.held_cancel.send_replace(Some(request));
    }

    #[allow(dead_code)]
    pub async fn wait_for_held_withdrawal(&self, timeout: Duration) {
        tokio::time::timeout(timeout, self.state.cancel_arrived.notified())
            .await
            .expect("timed out waiting for the withdrawal");
    }

    #[allow(dead_code)]
    pub fn release_withdrawal(&self) {
        self.state.held_cancel.send_replace(None);
    }

    #[allow(dead_code)]
    pub fn cancel_calls(&self) -> Vec<RecordedCaseworkCall> {
        self.recorded_calls()
            .into_iter()
            .filter(|call| call.method == "POST" && is_review_cancel_path(&call.path))
            .collect()
    }

    pub async fn wait_for_dropped_create(&self, timeout: Duration) -> Uuid {
        let mut rx = self.state.dropped_create_tx.subscribe();
        if let Some(request_id) = *rx.borrow() {
            return request_id;
        }
        tokio::time::timeout(timeout, async move {
            loop {
                rx.changed()
                    .await
                    .expect("CaseworkProxy dropped_create watch channel closed");
                if let Some(request_id) = *rx.borrow() {
                    return request_id;
                }
            }
        })
        .await
        .expect("timed out waiting for CaseworkProxy to drop first create response")
    }

    pub fn set_result_tamper(&self, tamper: ResultTamper) {
        *self.state.result_tamper.lock().expect("lock result_tamper") = tamper;
    }

    pub fn recorded_calls(&self) -> Vec<RecordedCaseworkCall> {
        self.state
            .recorded_calls
            .lock()
            .expect("lock recorded_calls")
            .clone()
    }

    pub fn cancel_call_count(&self) -> usize {
        self.state
            .recorded_calls
            .lock()
            .expect("lock recorded_calls")
            .iter()
            .filter(|call| call.method == "POST" && is_review_cancel_path(&call.path))
            .count()
    }

    pub fn create_calls(&self) -> Vec<RecordedCaseworkCall> {
        self.state
            .recorded_calls
            .lock()
            .expect("lock recorded_calls")
            .iter()
            .filter(|call| call.method == "POST" && call.path == "/v1/review-requests")
            .cloned()
            .collect()
    }
}

impl Drop for CaseworkProxy {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn is_review_result_path(path: &str) -> bool {
    path.strip_prefix("/v1/review-requests/")
        .and_then(|rest| rest.strip_suffix("/result"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

fn is_review_cancel_path(path: &str) -> bool {
    path.strip_prefix("/v1/review-requests/")
        .and_then(|rest| rest.strip_suffix("/cancel"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

fn apply_result_tamper(body: &[u8], tamper: ResultTamper) -> Vec<u8> {
    let mut doc: Value = serde_json::from_slice(body)
        .expect("upstream Casework 200 /result body must be valid JSON");
    match tamper {
        ResultTamper::None => return body.to_vec(),
        ResultTamper::WrongRequestId => {
            let original = doc["requestId"].as_str().unwrap_or_default().to_owned();
            let mut replacement = Uuid::new_v4().to_string();
            while replacement == original {
                replacement = Uuid::new_v4().to_string();
            }
            doc["requestId"] = json!(replacement);
        }
        ResultTamper::WrongSubjectId => {
            doc["subject"]["id"] = json!("other-application-999");
        }
        ResultTamper::WrongSubjectVersion => {
            doc["subject"]["version"] = json!("999");
        }
        ResultTamper::WrongSubjectDigest => {
            doc["subject"]["digest"] = json!(format!("sha256:{}", "e".repeat(64)));
        }
        ResultTamper::WrongPolicyId => {
            doc["policy"]["id"] = json!("other-policy");
        }
        ResultTamper::WrongPolicyDigest => {
            doc["policy"]["digest"] = json!(format!("sha256:{}", "0".repeat(64)));
        }
        ResultTamper::WrongSubmissionDigest => {
            doc["submissionDigest"] = json!(format!("sha256:{}", "f".repeat(64)));
        }
        ResultTamper::MissingStructuredAnswerField => {
            let result = doc
                .get_mut("result")
                .and_then(Value::as_object_mut)
                .expect("tampering MissingStructuredAnswerField requires result object");
            result.remove("arrangement");
        }
        ResultTamper::InvalidArrangementEnum => {
            let result = doc
                .get_mut("result")
                .and_then(Value::as_object_mut)
                .expect("tampering InvalidArrangementEnum requires result object");
            result.insert("arrangement".to_owned(), json!("unlisted-arrangement"));
        }
        ResultTamper::WrongAnswerStatusApproved => {
            let obj = doc
                .as_object_mut()
                .expect("tampering WrongAnswerStatusApproved requires JSON object");
            obj.insert("status".to_owned(), json!("approved"));
            // Approved ReviewResult forbids a `result` object under the wire contract.
            obj.remove("result");
        }
        ResultTamper::WrongDecisionStatusAnswered => {
            let obj = doc
                .as_object_mut()
                .expect("tampering WrongDecisionStatusAnswered requires JSON object");
            obj.insert("status".to_owned(), json!("answered"));
            obj.insert("outcome".to_owned(), json!("grant"));
            obj.insert(
                "result".to_owned(),
                json!({ "arrangement": "boarding-ramp" }),
            );
        }
        ResultTamper::AnsweredMissingOutcome => {
            let obj = doc
                .as_object_mut()
                .expect("tampering AnsweredMissingOutcome requires JSON object");
            obj.remove("outcome");
        }
        ResultTamper::UndeclaredOutcome => {
            let obj = doc
                .as_object_mut()
                .expect("tampering UndeclaredOutcome requires JSON object");
            obj.insert("outcome".to_owned(), json!("unexpected-outcome"));
        }
    }
    serde_json::to_vec(&doc).expect("re-encode tampered ReviewResult JSON")
}

async fn proxy_request(
    State(state): State<Arc<ProxyState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_owned();
    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let upstream_url = format!("{}{}", state.upstream_origin, path_and_query);
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let caller = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(|token| registry_platform_httputil::BearerToken::new(token).ok())
        .and_then(|token| token.caller_digest());

    let mut forward_headers = HeaderMap::new();
    for (name, value) in &headers {
        if *name == HOST
            || *name == CONNECTION
            || *name == TRANSFER_ENCODING
            || *name == CONTENT_LENGTH
        {
            continue;
        }
        forward_headers.append(name.clone(), value.clone());
    }

    let mut held = state.held_cancel.subscribe();
    let holds = |request: &Option<Uuid>| {
        request.is_some_and(|request| path == format!("/v1/review-requests/{request}/cancel"))
    };
    if method == Method::POST && holds(&held.borrow()) {
        state.cancel_arrived.notify_one();
        let _released = held.wait_for(|request| !holds(request)).await;
    }

    let upstream = state
        .client
        .request(method.clone(), &upstream_url)
        .headers(forward_headers)
        .body(body.clone())
        .send()
        .await
        .unwrap_or_else(|error| panic!("CaseworkProxy forward {method} {upstream_url}: {error}"));

    let status = upstream.status();
    let upstream_headers = upstream.headers().clone();
    let upstream_bytes = upstream
        .bytes()
        .await
        .expect("read upstream Casework response bytes");

    let accepted_request = (method == Method::POST
        && path == "/v1/review-requests"
        && matches!(status, StatusCode::CREATED | StatusCode::OK))
    .then(|| {
        let accepted: Value = serde_json::from_slice(&upstream_bytes)
            .expect("upstream Casework create response must be JSON");
        let request_id_str = accepted["requestId"]
            .as_str()
            .expect("upstream Casework create response carries requestId");
        Uuid::parse_str(request_id_str).expect("upstream Casework create requestId is a valid UUID")
    });

    state
        .recorded_calls
        .lock()
        .expect("lock recorded_calls")
        .push(RecordedCaseworkCall {
            method: method.as_str().to_owned(),
            path: path.clone(),
            idempotency_key,
            caller,
            accepted_request,
            body: body.to_vec(),
        });

    let injected = accepted_request.and_then(|_| state.next_create.lock().unwrap().take());
    if let Some(reply) = injected {
        state.dropped_create_tx.send_replace(accepted_request);
        match reply {
            FirstCreateReply::AfterTimeout => tokio::time::sleep(Duration::from_secs(3)).await,
            FirstCreateReply::GatewayError => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(CONTENT_TYPE, "text/plain")],
                    "simulated dropped create response after upstream Casework commit",
                )
                    .into_response()
            }
        }
    }

    if method == Method::POST
        && is_review_cancel_path(&path)
        && status == StatusCode::OK
        && state.drop_next_cancel.swap(false, Ordering::SeqCst)
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(CONTENT_TYPE, "text/plain")],
            "simulated dropped cancel response after upstream Casework commit",
        )
            .into_response();
    }

    let tamper = *state.result_tamper.lock().expect("lock result_tamper");
    let (response_bytes, mutated) = if method == Method::GET
        && is_review_result_path(&path)
        && status == StatusCode::OK
        && tamper != ResultTamper::None
    {
        (apply_result_tamper(&upstream_bytes, tamper), true)
    } else {
        (upstream_bytes.to_vec(), false)
    };

    let mut builder = Response::builder().status(status);
    for (name, value) in &upstream_headers {
        if *name == CONNECTION || *name == TRANSFER_ENCODING {
            continue;
        }
        if mutated && *name == CONTENT_LENGTH {
            continue;
        }
        builder = builder.header(name.clone(), value.clone());
    }
    builder
        .body(Body::from(response_bytes))
        .expect("build proxied Casework response")
}
