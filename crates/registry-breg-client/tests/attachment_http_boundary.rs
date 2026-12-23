// SPDX-License-Identifier: Apache-2.0

//! The three attachment exchanges are exact: one request each, the engine's own
//! route, and a response shape the client refuses to relax.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use axum::routing::any;
use axum::Router;
use registry_breg_client::{
    BRegActionInvocationRequest, BRegIdempotencyKey, BRegProblemCode, BRegProposal,
    BRegProtocolFailure, BaseRegistryClient, BaseRegistryClientConfig, BaseRegistryClientError,
};
use registry_platform_httputil::client::{BearerToken, TokenError, TokenProvider};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use url::Url;

const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const RECORD_ID: &str = "00000000-0000-4000-8000-000000000001";
const SERVER_ETAG: &str = "\"breg-record-000000000001\"";
const REVISION: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SLOT: &str = "supporting-file";
const PDF: &[u8] = b"%PDF-1.7 governed bytes";

#[derive(Clone, Debug)]
struct CapturedRequest {
    method: String,
    uri: String,
    authorization: Option<String>,
    accept: Option<String>,
    content_type: Option<String>,
    idempotency_key: Option<String>,
    if_match: Option<String>,
    document_type: Option<String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct MockResponse {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockResponse {
    fn json(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("traceparent".into(), TRACEPARENT.into()),
            ],
            body: serde_json::to_vec(&body).expect("fixture serializes"),
        }
    }

    fn bytes(status: StatusCode, content_type: &str, body: &[u8]) -> Self {
        Self {
            status,
            headers: vec![
                ("content-type".into(), content_type.into()),
                ("traceparent".into(), TRACEPARENT.into()),
            ],
            body: body.to_vec(),
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn without_header(mut self, name: &str) -> Self {
        self.headers
            .retain(|(candidate, _)| !candidate.eq_ignore_ascii_case(name));
        self
    }
}

#[derive(Clone)]
struct MockState {
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    responses: Arc<Mutex<VecDeque<MockResponse>>>,
}

async fn handler(State(state): State<MockState>, request: Request<Body>) -> Response<Body> {
    let captured = CapturedRequest {
        method: request.method().to_string(),
        uri: request.uri().to_string(),
        authorization: header(&request, "authorization"),
        accept: header(&request, "accept"),
        content_type: header(&request, "content-type"),
        idempotency_key: header(&request, "idempotency-key"),
        if_match: header(&request, "if-match"),
        document_type: header(&request, "registry-document-type"),
        body: to_bytes(request.into_body(), 3 * 1024 * 1024)
            .await
            .expect("bounded request body")
            .to_vec(),
    };
    state
        .requests
        .lock()
        .expect("request capture lock")
        .push(captured);
    let spec = state
        .responses
        .lock()
        .expect("response queue lock")
        .pop_front()
        .unwrap_or_else(|| {
            MockResponse::json(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"unexpectedRequest": true}),
            )
        });
    let mut response = Response::new(Body::from(spec.body));
    *response.status_mut() = spec.status;
    for (name, value) in spec.headers {
        response.headers_mut().append(
            HeaderName::from_bytes(name.as_bytes()).expect("fixture header name"),
            HeaderValue::from_str(&value).expect("fixture header value"),
        );
    }
    response
}

fn header(request: &Request<Body>, name: &str) -> Option<String> {
    request
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

#[derive(Debug)]
struct CountingToken(AtomicUsize);

#[async_trait]
impl TokenProvider for CountingToken {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        BearerToken::new("attachment-boundary-token")
    }
}

struct TestClient {
    client: BaseRegistryClient,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    token: Arc<CountingToken>,
}

async fn test_client(responses: Vec<MockResponse>) -> TestClient {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let responses = Arc::new(Mutex::new(VecDeque::from(responses)));
    let state = MockState {
        requests: requests.clone(),
        responses,
    };
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock Base Registry Engine");
    let address = listener.local_addr().expect("mock address");
    tokio::spawn(async move {
        axum::serve(
            listener,
            Router::new().fallback(any(handler)).with_state(state),
        )
        .await
        .expect("serve mock Base Registry Engine");
    });
    let token = Arc::new(CountingToken(AtomicUsize::new(0)));
    let config = BaseRegistryClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/tenant/base")).expect("base URL"),
    )
    .with_token_provider(token.clone());
    TestClient {
        client: BaseRegistryClient::new(config).expect("client"),
        requests,
        token,
    }
}

fn download_response() -> MockResponse {
    MockResponse::bytes(StatusCode::OK, "application/pdf", PDF)
        .with_header("content-disposition", "attachment")
        .with_header("x-content-type-options", "nosniff")
        .with_header("cache-control", "no-store")
        .with_header("vary", "authorization")
}

fn problem_response(code: BRegProblemCode, detail: &str) -> MockResponse {
    MockResponse::json(
        StatusCode::from_u16(code.status()).expect("registered status"),
        json!({
            "type": format!("https://id.registrystack.org/problems/registry-breg/{}",
                code.code().replace('.', "/")),
            "title": problem_title(code.status()),
            "status": code.status(),
            "detail": detail,
            "code": code.code(),
            "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
        }),
    )
    .without_header("content-type")
    .with_header("content-type", "application/problem+json")
    .with_header("cache-control", "no-store")
}

fn problem_title(status: u16) -> &'static str {
    match status {
        404 => "Not Found",
        409 => "Conflict",
        412 => "Precondition Failed",
        415 => "Unsupported Media Type",
        428 => "Precondition Required",
        _ => panic!("unregistered problem status"),
    }
}

fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}
fn proposal_document() -> Value {
    let path = format!("/v1/proposals/{RECORD_ID}/attachments/{SLOT}");
    let sha256: String = Sha256::digest(PDF)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    json!({"id":RECORD_ID,"actionId":"correct","actionRevision":REVISION,"submissionVersion":2,"revision":3,"state":"draft","links":{},
        "attachments":{SLOT:{"id":SLOT,"required":false,"maximumBytes":1024,"contentTypes":["application/pdf"],"classification":"restricted",
            "value":{"submissionVersion":2,"sha256":sha256,
                "contentType":"application/pdf","byteSize":PDF.len(),"uploadedAt":"2026-09-19T00:01:00Z","verificationStatus":"notRequired"},"links":{
            "download":{"method":"GET","path":format!("{path}?submissionVersion=2"),"accessProfile":"writer","operation":"download"},
            "upload":{"method":"PATCH","path":path,"accessProfile":"writer","operation":"upload","ifMatch":SERVER_ETAG},
            "remove":{"method":"DELETE","path":path,"accessProfile":"writer","operation":"remove","ifMatch":SERVER_ETAG}}}}})
}
fn proposal_response() -> MockResponse {
    let mut receipt = proposal_document();
    receipt["revision"] = json!(4);
    MockResponse::json(StatusCode::OK, receipt)
        .with_header("cache-control", "no-store")
        .with_header("vary", "authorization, accept")
}

fn addition_document(state: &str, revision: u64, filled: bool) -> Value {
    let mut value = proposal_document();
    value["state"] = json!(state);
    value["revision"] = json!(revision);
    if state == "submitted" {
        value["effectDigest"] = json!(REVISION);
    }
    value["links"]["submit"] = json!({"method":"POST","path":format!("/v1/proposals/{RECORD_ID}/submit"),
        "accessProfile":"writer","operation":"submit","ifMatch":SERVER_ETAG});
    value["additions"] = json!({"other":{"id":"other","maximumBytes":1024,"maximumCount":2,
        "contentTypes":["application/pdf"],"classification":"restricted","items":[],"links":{
            "add":{"method":"POST","path":format!("/v1/proposals/{RECORD_ID}/additions/other"),
                "accessProfile":"writer","operation":"add","ifMatch":SERVER_ETAG}}}});
    if filled {
        let id = "00000000-0000-4000-8000-000000000002";
        let sha256 = Sha256::digest(PDF)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        value["additions"]["other"]["items"] = json!([{"id":id,"submissionVersion":2,
            "sha256":sha256,"byteSize":PDF.len(),"contentType":"application/pdf","addedAt":"2026-11-27T00:00:00Z",
            "verificationStatus":"notRequired","links":{"download":{"method":"GET",
                "path":format!("/v1/proposals/{RECORD_ID}/additions/{id}?submissionVersion=2"),
                "accessProfile":"writer","operation":"download"}}}]);
    }
    value
}

#[tokio::test]
async fn additions_send_exact_raw_bytes_and_download_under_the_callers_token() {
    let response = |value| {
        MockResponse::json(StatusCode::OK, value)
            .with_header("cache-control", "no-store")
            .with_header("vary", "authorization, accept")
    };
    let (fixture, draft) = selected_with_document(
        addition_document("draft", 3, false),
        vec![
            response(addition_document("submitted", 4, false)),
            response(addition_document("submitted", 5, true)),
            download_response(),
        ],
    )
    .await;
    let client = &fixture.client;
    let submitted = client
        .execute_proposal(
            &client
                .prepare_proposal(&draft, "submit", json!({}), &key("addition-submit"))
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let requests_before = fixture.requests.lock().unwrap().len();
    for (media, bytes) in [
        ("application/pdf", b"".as_slice()),
        ("text/plain", PDF),
        ("application/pdf", &[0; 1025]),
    ] {
        assert!(client
            .add_proposal_addition(&submitted, "other", media, bytes, &key("invalid-addition"))
            .await
            .is_err());
    }
    assert_eq!(fixture.requests.lock().unwrap().len(), requests_before);
    let added = client
        .add_proposal_addition(
            &submitted,
            "other",
            "application/pdf",
            PDF,
            &key("addition-one"),
        )
        .await
        .unwrap()
        .value;
    let downloaded = client
        .download_proposal_addition(&added, "00000000-0000-4000-8000-000000000002")
        .await
        .unwrap();
    assert_eq!(downloaded.value.as_bytes(), PDF);
    let requests = fixture.requests.lock().unwrap();
    let upload = &requests[requests_before];
    assert_eq!(upload.method, "POST");
    assert_eq!(
        upload.uri,
        format!("/tenant/base/v1/proposals/{RECORD_ID}/additions/other?accessProfile=writer")
    );
    assert_eq!(upload.body, PDF);
    assert_eq!(upload.if_match.as_deref(), Some(SERVER_ETAG));
    assert_eq!(upload.idempotency_key.as_deref(), Some("addition-one"));
    let download = &requests[requests_before + 1];
    assert_eq!(download.method, "GET");
    assert!(download.uri.contains(
        "/additions/00000000-0000-4000-8000-000000000002?accessProfile=writer&submissionVersion=2"
    ));
    assert!(upload.authorization.is_some());
    assert!(download.authorization.is_some());
}
fn action_metadata() -> Value {
    json!({"id":"attachment-test","version":"1","revision":REVISION,"metadataVersion":"2","recordTypes":[],"operations":[],"actions":[{
        "id":"correct","apiName":"correct","revision":REVISION,"display":{},"execution":{"mode":"proposal"},"route":"/v1/actions/correct/proposals","inputMode":"fixed","inputs":[],"referenceInputs":[],"requiredConditionKeys":[],"resultEffects":[],"access":{"selectedProfile":"writer"},
        "routes":{"start":{"method":"POST","path":"/v1/actions/correct/proposals","operationId":"actions.correct.start","requiresIdempotencyKey":true,"inputSchema":"action-correct-invoke-input","responseSchema":"action-correct-invoke-response"}},
        "bounds":{"maximumTargets":16,"maximumFieldMutations":128,"maximumSnapshotBytes":2097152}}]})
}
async fn selected(responses: Vec<MockResponse>) -> (TestClient, BRegProposal) {
    selected_with_document(proposal_document(), responses).await
}
async fn selected_with_document(
    document: Value,
    responses: Vec<MockResponse>,
) -> (TestClient, BRegProposal) {
    let metadata = action_metadata();
    let mut queue = vec![
        MockResponse::json(StatusCode::OK, metadata)
            .with_header("cache-control", "no-store")
            .with_header("vary", "authorization, accept"),
        MockResponse::json(StatusCode::CREATED, document)
            .with_header("cache-control", "no-store")
            .with_header("vary", "authorization, accept"),
    ];
    queue.extend(responses);
    let fixture = test_client(queue).await;
    let metadata = fixture
        .client
        .registry_contract(Some("writer"))
        .await
        .unwrap();
    let action = metadata.value.select_action("correct", "writer").unwrap();
    let input = BRegActionInvocationRequest::new(&action, serde_json::Map::new(), None).unwrap();
    let proposal = fixture
        .client
        .start_proposal(&action, &input, &key("start"))
        .await
        .unwrap()
        .value;
    (fixture, proposal)
}
/// The first answer to a Start is lost, and the register changes twice. The
/// held receipt names the revision the first send met: that of the command or
/// any later one, never an older one.
#[tokio::test]
async fn a_recovered_start_accepts_the_receipt_of_every_register_since_its_command() {
    let revision = |digit: &str| format!("sha256:{}", digit.repeat(64));
    let earlier = |register: &str, action: &str| json!({"registryRevision": revision(register), "revision": revision(action)});
    let metadata = |register: &str, action: &str, continues_from: Value| {
        let mut metadata = action_metadata();
        metadata["revision"] = json!(revision(register));
        metadata["actions"][0]["revision"] = json!(revision(action));
        metadata["actions"][0]["continuesFrom"] = continues_from;
        MockResponse::json(StatusCode::OK, metadata)
            .with_header("cache-control", "no-store")
            .with_header("vary", "authorization, accept")
    };
    let receipt = |action: &str| {
        let mut document = proposal_document();
        document["actionRevision"] = json!(revision(action));
        MockResponse::json(StatusCode::CREATED, document)
            .with_header("cache-control", "no-store")
            .with_header("vary", "authorization, accept")
    };
    let cases = [("a", true), ("b", true), ("c", true), ("d", false)];
    let fixture = test_client(
        [
            metadata("1", "a", json!([])),
            metadata("2", "b", json!([earlier("1", "a")])),
            metadata("3", "c", json!([earlier("2", "b"), earlier("1", "a")])),
        ]
        .into_iter()
        .chain(cases.iter().map(|(action, _)| receipt(action)))
        .chain([receipt("a")])
        .collect(),
    )
    .await;
    let client = &fixture.client;
    let mut actions = Vec::new();
    for _ in 0..3 {
        let metadata = client.registry_contract(Some("writer")).await.unwrap();
        actions.push(metadata.value.select_action("correct", "writer").unwrap());
    }
    let inputs = serde_json::Map::new();
    let recovered = |register: usize| {
        let request =
            BRegActionInvocationRequest::new(&actions[register], inputs.clone(), None).unwrap();
        let prepared = client
            .prepare_action(&actions[register], &request, &key("start"))
            .unwrap();
        client
            .recover_continued_action(&actions[2], &prepared, &inputs, &key("start"))
            .unwrap()
    };
    let from_the_first = recovered(0);
    for (action, known) in cases {
        let answer = client
            .start_proposal(&actions[2], &from_the_first, &key("start"))
            .await;
        match answer {
            Ok(proposal) if known => {
                assert_eq!(proposal.value.action_revision(), revision(action));
            }
            Err(error) if !known => assert!(error.is_outcome_unknown(), "{action}"),
            _ => panic!("unexpected answer to the receipt of {action}"),
        }
    }
    let error = client
        .start_proposal(&actions[2], &recovered(1), &key("start"))
        .await
        .expect_err("the command did not exist under the first register");
    assert!(error.is_outcome_unknown());
}

#[tokio::test]
async fn proposal_mutation_receipt_failures_preserve_unknown_outcome_and_exact_recovery() {
    let response = |status, value| {
        MockResponse::json(status, value)
            .with_header("cache-control", "no-store")
            .with_header("vary", "authorization, accept")
    };
    let mut original = proposal_document();
    original["links"]["submit"] = json!({"method":"POST","path":format!("/v1/proposals/{RECORD_ID}/submit"),
        "accessProfile":"writer","operation":"submit","ifMatch":SERVER_ETAG});
    let mut known_failures = vec![];
    for start in [true, false] {
        let mut valid = original.clone();
        if !start {
            valid["revision"] = json!(4);
            valid["state"] = json!("submitted");
            valid["effectDigest"] = json!(REVISION);
        }
        let mut wrong_action = valid.clone();
        wrong_action["actionRevision"] = json!(format!("sha256:{}", "b".repeat(64)));
        let mut wrong_profile = valid.clone();
        wrong_profile["attachments"][SLOT]["links"]["upload"]["accessProfile"] = json!("other");
        let mut wrong_progress = valid.clone();
        if start {
            wrong_progress["state"] = json!("submitted");
            wrong_progress["effectDigest"] = json!(REVISION);
        } else {
            wrong_progress["revision"] = json!(3);
        }
        for (name, invalid) in [
            ("structure", json!({})),
            ("action", wrong_action),
            ("profile", wrong_profile),
            ("progress", wrong_progress),
        ] {
            let status = if start {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            let replies = vec![
                response(status, invalid),
                response(status, valid.clone()),
                response(status, valid.clone()),
            ];
            let (fixture, held) = if start {
                let mut queue = vec![response(StatusCode::OK, action_metadata())];
                queue.extend(replies);
                (test_client(queue).await, None)
            } else {
                let (fixture, held) = selected_with_document(original.clone(), replies).await;
                (fixture, Some(held))
            };
            if start {
                let metadata = fixture
                    .client
                    .registry_contract(Some("writer"))
                    .await
                    .unwrap()
                    .value;
                let action = metadata.select_action("correct", "writer").unwrap();
                let input = BRegActionInvocationRequest::new(&action, serde_json::Map::new(), None)
                    .unwrap();
                let error = fixture
                    .client
                    .start_proposal(&action, &input, &key("recover-start"))
                    .await
                    .err()
                    .unwrap();
                if !error.is_outcome_unknown() {
                    known_failures.push(format!("start:{name}:{}", error.kind()));
                } else {
                    assert!(matches!(
                        error,
                        BaseRegistryClientError::Protocol {
                            status: 201,
                            failure: BRegProtocolFailure::Body,
                            ..
                        }
                    ));
                    assert!(error.trace_id().is_some());
                }
                assert_eq!(
                    fixture.requests.lock().unwrap().len(),
                    2,
                    "Start must not resend malformed success"
                );
                for _ in 0..2 {
                    fixture
                        .client
                        .start_proposal(&action, &input, &key("recover-start"))
                        .await
                        .unwrap();
                }
            } else {
                let attempt = fixture
                    .client
                    .prepare_proposal(
                        held.as_ref().unwrap(),
                        "submit",
                        json!({}),
                        &key("recover-submit"),
                    )
                    .unwrap();
                let error = fixture
                    .client
                    .execute_proposal(&attempt)
                    .await
                    .err()
                    .unwrap();
                if !error.is_outcome_unknown() {
                    known_failures.push(format!("submit:{name}:{}", error.kind()));
                } else {
                    assert!(matches!(
                        error,
                        BaseRegistryClientError::Protocol {
                            status: 200,
                            failure: BRegProtocolFailure::Body,
                            ..
                        }
                    ));
                    assert!(error.trace_id().is_some());
                }
                assert_eq!(
                    fixture.requests.lock().unwrap().len(),
                    3,
                    "Submit must not resend malformed success"
                );
                for _ in 0..2 {
                    fixture.client.execute_proposal(&attempt).await.unwrap();
                }
            }
            let requests = fixture.requests.lock().unwrap();
            let attempts = &requests[requests.len() - 3..];
            for replay in &attempts[1..] {
                assert_eq!(replay.method, attempts[0].method);
                assert_eq!(replay.uri, attempts[0].uri);
                assert_eq!(replay.body, attempts[0].body);
                assert_eq!(replay.if_match, attempts[0].if_match);
                assert_eq!(replay.idempotency_key, attempts[0].idempotency_key);
            }
        }
    }
    assert!(
        known_failures.is_empty(),
        "post-send receipt failures reported known-no-effect: {known_failures:?}"
    );
}

#[tokio::test]
async fn upload_download_and_delete_use_exact_promoted_proposal_routes() {
    let (fixture, proposal) = selected(vec![proposal_response(), download_response(), {
        let mut removed = proposal_document();
        removed["revision"] = json!(4);
        removed["attachments"][SLOT]
            .as_object_mut()
            .unwrap()
            .remove("value");
        MockResponse::json(StatusCode::OK, removed)
            .with_header("cache-control", "no-store")
            .with_header("vary", "authorization, accept")
    }])
    .await;
    fixture
        .client
        .upload_proposal_attachment(&proposal, SLOT, "application/pdf", PDF, &key("upload"))
        .await
        .unwrap();
    let bytes = fixture
        .client
        .download_proposal_attachment(&proposal, SLOT)
        .await
        .unwrap();
    assert_eq!(bytes.value.as_bytes(), PDF);
    assert!(bytes.metadata.etag().is_none());
    fixture
        .client
        .delete_proposal_attachment(&proposal, SLOT, &key("remove"))
        .await
        .unwrap();
    assert_eq!(fixture.token.0.load(Ordering::SeqCst), 5);
    let requests = fixture.requests.lock().unwrap();
    assert_eq!(requests.len(), 5);
    for (request, method) in requests[2..].iter().zip(["PATCH", "GET", "DELETE"]) {
        assert_eq!(request.method, method);
        assert_eq!(
            request.authorization.as_deref(),
            Some("Bearer attachment-boundary-token")
        );
    }
    let path = format!("/tenant/base/v1/proposals/{RECORD_ID}/attachments/{SLOT}");
    assert_eq!(requests[2].uri, format!("{path}?accessProfile=writer"));
    assert_eq!(requests[2].body, PDF);
    assert_eq!(requests[2].content_type.as_deref(), Some("application/pdf"));
    assert_eq!(requests[2].accept.as_deref(), Some("application/json"));
    assert_eq!(requests[2].if_match.as_deref(), Some(SERVER_ETAG));
    assert_eq!(requests[2].idempotency_key.as_deref(), Some("upload"));
    assert_eq!(
        requests[3].uri,
        format!("{path}?accessProfile=writer&submissionVersion=2")
    );
    assert_eq!(requests[3].accept.as_deref(), Some("*/*"));
    assert!(requests[3].if_match.is_none());
    assert!(requests[3].idempotency_key.is_none());
    assert_eq!(requests[4].uri, format!("{path}?accessProfile=writer"));
    assert_eq!(requests[4].if_match.as_deref(), Some(SERVER_ETAG));
    assert_eq!(requests[4].idempotency_key.as_deref(), Some("remove"));
    assert!(requests[4].body.is_empty());
}
#[tokio::test]
async fn attachment_receipts_confirm_the_selected_slot_effect() {
    const REPLACEMENT: &[u8] = b"replacement-private-canary";
    let mut replacement = proposal_document();
    replacement["revision"] = json!(4);
    replacement["attachments"][SLOT]["value"]["sha256"] = json!(Sha256::digest(REPLACEMENT)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>());
    replacement["attachments"][SLOT]["value"]["byteSize"] = json!(REPLACEMENT.len());
    let mut removed = proposal_document();
    removed["revision"] = json!(4);
    removed["attachments"][SLOT]
        .as_object_mut()
        .unwrap()
        .remove("value");
    let mut cases = vec![];
    let mut unchanged = proposal_document();
    unchanged["revision"] = json!(4);
    cases.push(("upload-unchanged", false, unchanged.clone()));
    cases.push(("delete-unchanged", true, unchanged.clone()));
    let mut other = unchanged.clone();
    let mut sibling = other["attachments"][SLOT].clone();
    sibling["id"] = json!("other");
    sibling["links"] = json!({});
    sibling["value"]["sha256"] = json!("b".repeat(64));
    other["attachments"]["other"] = sibling;
    cases.push(("upload-other-slot", false, other.clone()));
    cases.push(("delete-other-slot", true, other));
    let mut missing = replacement.clone();
    missing["attachments"] = json!({});
    cases.push(("upload-missing-slot", false, missing.clone()));
    cases.push(("delete-missing-slot", true, missing));
    for (field, value) in [
        ("sha256", json!("c".repeat(64))),
        ("contentType", json!("text/plain")),
        ("byteSize", json!(REPLACEMENT.len() + 1)),
    ] {
        let mut wrong = replacement.clone();
        wrong["attachments"][SLOT]["value"][field] = value;
        cases.push((field, false, wrong));
    }
    let response = |value| {
        MockResponse::json(StatusCode::OK, value)
            .with_header("cache-control", "no-store")
            .with_header("vary", "authorization, accept")
    };
    cases.push(("malformed-proposal", false, json!({})));
    let mut accepted = vec![];
    for (name, deletion, current) in cases {
        let (fixture, held) = selected(vec![response(current)]).await;
        let outcome = if deletion {
            fixture
                .client
                .delete_proposal_attachment(&held, SLOT, &key("exact-remove"))
                .await
        } else {
            fixture
                .client
                .upload_proposal_attachment(
                    &held,
                    SLOT,
                    "application/pdf",
                    REPLACEMENT,
                    &key("exact-upload"),
                )
                .await
        };
        match outcome {
            Ok(_) => accepted.push(name),
            Err(error) => {
                assert!(
                    error.is_outcome_unknown(),
                    "{name}: receipt refusal cannot prove rollback"
                );
                assert!(matches!(
                    &error,
                    BaseRegistryClientError::Protocol {
                        status: 200,
                        failure: BRegProtocolFailure::Body,
                        ..
                    }
                ));
                assert!(error.trace_id().is_some());
                let text = format!("{error:?}");
                assert!(!text.contains("replacement-private-canary"));
                assert!(!text.contains("attachment-boundary-token"));
            }
        }
        assert_eq!(fixture.requests.lock().unwrap().len(), 3, "{name}");
    }
    assert!(
        accepted.is_empty(),
        "accepted unrelated attachment effects: {accepted:?}"
    );
    // Omitted metadata is permitted with both writable-only and narrowed read authority.
    for writable_only in [false, true] {
        let mut original = proposal_document();
        let mut omitted = original.clone();
        omitted["revision"] = json!(4);
        omitted["attachments"][SLOT]
            .as_object_mut()
            .unwrap()
            .remove("value");
        if writable_only {
            original["attachments"][SLOT]
                .as_object_mut()
                .unwrap()
                .remove("value");
            original["attachments"][SLOT]["links"]
                .as_object_mut()
                .unwrap()
                .remove("download");
        }
        omitted["attachments"][SLOT]["links"]
            .as_object_mut()
            .unwrap()
            .remove("download");
        let (fixture, held) =
            selected_with_document(original, vec![response(omitted.clone()), response(omitted)])
                .await;
        fixture
            .client
            .upload_proposal_attachment(
                &held,
                SLOT,
                "application/pdf",
                REPLACEMENT,
                &key("omitted-upload"),
            )
            .await
            .unwrap();
        fixture
            .client
            .delete_proposal_attachment(&held, SLOT, &key("absent-remove"))
            .await
            .unwrap();
    }
    let (fixture, held) = selected(vec![proposal_response()]).await;
    fixture
        .client
        .upload_proposal_attachment(&held, SLOT, "application/pdf", PDF, &key("same-bytes"))
        .await
        .unwrap();
    for (deletion, current) in [(false, replacement), (true, removed)] {
        let (fixture, held) = selected(vec![response(current.clone()), response(current)]).await;
        for _ in 0..2 {
            if deletion {
                fixture
                    .client
                    .delete_proposal_attachment(&held, SLOT, &key("exact-remove"))
                    .await
                    .unwrap();
            } else {
                fixture
                    .client
                    .upload_proposal_attachment(
                        &held,
                        SLOT,
                        "application/pdf",
                        REPLACEMENT,
                        &key("exact-upload"),
                    )
                    .await
                    .unwrap();
            }
        }
        let requests = fixture.requests.lock().unwrap();
        assert_eq!(requests[2].body, requests[3].body);
        assert_eq!(requests[2].idempotency_key, requests[3].idempotency_key);
        assert_eq!(requests[2].if_match, requests[3].if_match);
    }
}

#[tokio::test]
async fn retained_attachment_download_uses_its_value_bound_and_current_upload_policy() {
    let mut retained = proposal_document();
    retained["attachments"][SLOT]["maximumBytes"] = json!(4);
    retained["attachments"][SLOT]["contentTypes"] = json!(["text/plain"]);
    let too_large = [PDF, b"x"].concat();
    let oversized = MockResponse::bytes(StatusCode::OK, "application/pdf", &too_large)
        .with_header("content-disposition", "attachment")
        .with_header("x-content-type-options", "nosniff")
        .with_header("cache-control", "no-store")
        .with_header("vary", "authorization");
    let (fixture, proposal) =
        selected_with_document(retained.clone(), vec![download_response(), oversized]).await;
    let downloaded = fixture
        .client
        .download_proposal_attachment(&proposal, SLOT)
        .await
        .unwrap();
    assert_eq!(downloaded.value.as_bytes(), PDF);
    assert_eq!(downloaded.value.media_type(), "application/pdf");
    assert!(matches!(
        fixture
            .client
            .download_proposal_attachment(&proposal, SLOT)
            .await,
        Err(BaseRegistryClientError::Transport {
            kind: registry_breg_client::TransportKind::ResponseTooLarge
        })
    ));
    for (media, bytes) in [
        ("application/pdf", PDF),
        ("text/plain", b"12345".as_slice()),
    ] {
        assert!(fixture
            .client
            .upload_proposal_attachment(&proposal, SLOT, media, bytes, &key("current-upload"))
            .await
            .is_err());
    }
    assert_eq!(fixture.requests.lock().unwrap().len(), 4);
    retained["attachments"][SLOT]["value"]["byteSize"] =
        json!(registry_breg_client::MAX_BREG_ATTACHMENT_BYTES + 1);
    assert!(BRegProposal::from_slice(&serde_json::to_vec(&retained).unwrap()).is_err());
}

#[tokio::test]
async fn download_requires_an_advertised_value_before_credentials_or_http() {
    let mut document = proposal_document();
    document["attachments"][SLOT]
        .as_object_mut()
        .unwrap()
        .remove("value");
    let (fixture, proposal) = selected_with_document(document, vec![]).await;
    let tokens = fixture.token.0.load(Ordering::SeqCst);
    let requests = fixture.requests.lock().unwrap().len();
    assert!(fixture
        .client
        .download_proposal_attachment(&proposal, SLOT)
        .await
        .is_err());
    assert_eq!(fixture.token.0.load(Ordering::SeqCst), tokens);
    assert_eq!(fixture.requests.lock().unwrap().len(), requests);
}

#[tokio::test]
async fn download_verifies_frozen_bytes_size_and_media_type() {
    for (media, bytes) in [
        ("application/pdf", vec![b'x'; PDF.len()]),
        ("application/pdf", PDF[..PDF.len() - 1].to_vec()),
        ("text/plain", PDF.to_vec()),
    ] {
        let response = download_response()
            .without_header("content-type")
            .with_header("content-type", media);
        let response = MockResponse {
            body: bytes,
            ..response
        };
        let (fixture, proposal) = selected(vec![response]).await;
        assert!(matches!(
            fixture
                .client
                .download_proposal_attachment(&proposal, SLOT)
                .await,
            Err(BaseRegistryClientError::Protocol {
                failure: BRegProtocolFailure::Body,
                ..
            })
        ));
        assert_eq!(fixture.requests.lock().unwrap().len(), 3);
    }
}

#[tokio::test]
async fn foreign_sources_missing_slots_and_disallowed_bytes_are_refused_before_io() {
    let (fixture, proposal) = selected(vec![]).await;
    for (mime, bytes) in [
        ("text/plain", PDF),
        ("application/pdf", b"".as_slice()),
        ("application/pdf", &vec![1; 1025]),
    ] {
        assert!(fixture
            .client
            .upload_proposal_attachment(&proposal, SLOT, mime, bytes, &key("bad"))
            .await
            .is_err());
    }
    assert!(fixture
        .client
        .delete_proposal_attachment(&proposal, "missing", &key("bad"))
        .await
        .is_err());
    let other = test_client(vec![]).await;
    assert!(other
        .client
        .download_proposal_attachment(&proposal, SLOT)
        .await
        .is_err());
    assert_eq!(fixture.requests.lock().unwrap().len(), 2);
    assert!(other.requests.lock().unwrap().is_empty());
}
/// A slot that accepts two kinds of document, as BReg describes it.
fn typed_document() -> Value {
    let mut document = proposal_document();
    let slot = &mut document["attachments"][SLOT];
    slot["label"] = json!("Proof of identity");
    slot["description"] = json!("A clear scan of one document.");
    slot["documentTypes"] = json!([
        {"id":"passport","label":"Passport"},
        {"id":"national-id","label":"National ID card"}
    ]);
    slot["value"]["documentType"] = json!("passport");
    document
}
#[tokio::test]
async fn a_typed_upload_states_its_document_and_its_receipt_must_repeat_it() {
    for (receipt_type, accepted) in [("national-id", true), ("passport", false)] {
        let mut receipt = typed_document();
        receipt["revision"] = json!(4);
        receipt["attachments"][SLOT]["value"]["documentType"] = json!(receipt_type);
        let (fixture, proposal) = selected_with_document(
            typed_document(),
            vec![MockResponse::json(StatusCode::OK, receipt)
                .with_header("cache-control", "no-store")
                .with_header("vary", "authorization, accept")],
        )
        .await;
        let uploaded = fixture
            .client
            .upload_typed_proposal_attachment(
                &proposal,
                SLOT,
                Some("national-id"),
                "application/pdf",
                PDF,
                &key("typed"),
            )
            .await;
        assert_eq!(
            uploaded.is_ok(),
            accepted,
            "{receipt_type}: {:?}",
            uploaded.err()
        );
        let requests = fixture.requests.lock().unwrap();
        assert_eq!(requests[2].document_type.as_deref(), Some("national-id"));
        assert_eq!(requests[2].body, PDF);
    }
}
#[tokio::test]
async fn an_upload_with_the_wrong_statement_is_refused_before_io() {
    let (typed, proposal) = selected_with_document(typed_document(), vec![]).await;
    for statement in [None, Some("library-card")] {
        assert!(typed
            .client
            .upload_typed_proposal_attachment(
                &proposal,
                SLOT,
                statement,
                "application/pdf",
                PDF,
                &key("bad")
            )
            .await
            .is_err());
    }
    let (untyped, proposal) = selected(vec![]).await;
    assert!(untyped
        .client
        .upload_typed_proposal_attachment(
            &proposal,
            SLOT,
            Some("passport"),
            "application/pdf",
            PDF,
            &key("bad")
        )
        .await
        .is_err());
    assert_eq!(typed.requests.lock().unwrap().len(), 2);
    assert_eq!(untyped.requests.lock().unwrap().len(), 2);
}
#[test]
fn slot_descriptions_and_new_submit_reasons_decode_exactly() {
    let document = typed_document();
    let proposal = BRegProposal::from_slice(&serde_json::to_vec(&document).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(&proposal).unwrap(), document);
    // A draft keeps a file whose type a new package retired.
    let mut retired = document.clone();
    retired["attachments"][SLOT]["value"]["documentType"] = json!("retired-card");
    assert!(BRegProposal::from_slice(&serde_json::to_vec(&retired).unwrap()).is_ok());
    let mut duplicate = document.clone();
    duplicate["attachments"][SLOT]["documentTypes"][1]["id"] = json!("passport");
    assert!(BRegProposal::from_slice(&serde_json::to_vec(&duplicate).unwrap()).is_err());
    for reason in ["attachment-not-allowed", "attachment-document-type"] {
        let mut blocked = document.clone();
        blocked["links"]["submit"] = json!({
            "method":"POST","path":format!("/v1/proposals/{RECORD_ID}/submit"),
            "accessProfile":"writer","operation":"submit","ifMatch":SERVER_ETAG,
            "availability":{"available":false,"observedRevision":blocked["revision"],
                "reason":reason,"recovery":"correct-input"}});
        assert!(
            BRegProposal::from_slice(&serde_json::to_vec(&blocked).unwrap()).is_ok(),
            "{reason}"
        );
        blocked["links"]["submit"]["availability"]["recovery"] = json!("retry");
        assert!(BRegProposal::from_slice(&serde_json::to_vec(&blocked).unwrap()).is_err());
    }
}
#[tokio::test]
async fn a_download_response_missing_its_governing_headers_is_refused() {
    for (label, response, expected) in [
        (
            "a missing content disposition",
            download_response().without_header("content-disposition"),
            BRegProtocolFailure::CachePolicy,
        ),
        (
            "a sniffable download",
            download_response().without_header("x-content-type-options"),
            BRegProtocolFailure::CachePolicy,
        ),
        (
            "a storable download",
            download_response().without_header("cache-control"),
            BRegProtocolFailure::CachePolicy,
        ),
        (
            "a download that varies on Accept",
            download_response()
                .without_header("vary")
                .with_header("vary", "authorization, accept"),
            BRegProtocolFailure::CachePolicy,
        ),
        (
            "an entity tag on a binary read",
            download_response().with_header("etag", SERVER_ETAG),
            BRegProtocolFailure::EntityTag,
        ),
        (
            "a profile link on a binary read",
            download_response().with_header("link", "<https://example.test>; rel=\"profile\""),
            BRegProtocolFailure::ProfileLink,
        ),
        (
            "a content type that is not a concrete media type",
            download_response()
                .without_header("content-type")
                .with_header("content-type", "application/pdf; charset=utf-8"),
            BRegProtocolFailure::MediaType,
        ),
        (
            "a missing content type",
            download_response().without_header("content-type"),
            BRegProtocolFailure::MediaType,
        ),
    ] {
        let (fixture, slot) = selected(vec![response]).await;
        let refusal = fixture
            .client
            .download_proposal_attachment(&slot, SLOT)
            .await
            .expect_err("the client refuses the response");
        let BaseRegistryClientError::Protocol { failure, .. } = refusal else {
            panic!("{label} must be a protocol refusal")
        };
        assert_eq!(failure, expected, "{label}");
    }
}

#[tokio::test]
async fn attachment_problems_keep_the_closed_problem_vocabulary() {
    for (code, detail) in [
        (
            BRegProblemCode::PreconditionRequired,
            "The mutation precondition is required.",
        ),
        (
            BRegProblemCode::PreconditionFailed,
            "The mutation precondition failed.",
        ),
        (
            BRegProblemCode::UnsupportedMediaType,
            "The request media type is not supported.",
        ),
    ] {
        let (fixture, proposal) = selected(vec![problem_response(code, detail)]).await;
        let error = fixture
            .client
            .upload_proposal_attachment(&proposal, SLOT, "application/pdf", PDF, &key("upload"))
            .await
            .unwrap_err();
        assert_eq!(error.problem_code(), Some(code));
    }
}
#[test]
fn inert_attachment_descriptors_refuse_another_submission_or_proposal() {
    for path in [
        format!("/v1/proposals/{RECORD_ID}/attachments/{SLOT}?submissionVersion=1"),
        format!("/v1/records/companies/{RECORD_ID}/attachments/{SLOT}?submissionVersion=2"),
    ] {
        let mut document = proposal_document();
        document["attachments"][SLOT]["links"]["download"]["path"] = json!(path);
        assert!(BRegProposal::from_slice(&serde_json::to_vec(&document).unwrap()).is_err());
    }
}
#[tokio::test]
async fn a_mutation_response_for_another_proposal_is_refused() {
    let mut document = proposal_document();
    document["id"] = json!("00000000-0000-4000-8000-000000000002");
    document["attachments"] = json!({});
    let response = MockResponse::json(StatusCode::OK, document)
        .with_header("cache-control", "no-store")
        .with_header("vary", "authorization, accept");
    let (fixture, proposal) = selected(vec![response]).await;
    assert!(fixture
        .client
        .delete_proposal_attachment(&proposal, SLOT, &key("remove"))
        .await
        .is_err());
}

fn repr_digest(bytes: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(bytes))
    )
}

#[tokio::test]
async fn record_attachment_download_uses_the_slot_route_and_verifies_the_stored_digest() {
    let fixture = test_client(vec![
        download_response().with_header("repr-digest", &repr_digest(PDF)),
        download_response().with_header("repr-digest", &repr_digest(b"other bytes")),
        download_response(),
        download_response()
            .with_header("repr-digest", &repr_digest(PDF))
            .with_header("repr-digest", &repr_digest(PDF)),
        problem_response(
            BRegProblemCode::ResourceNotFound,
            "The requested resource was not found.",
        ),
    ])
    .await;
    let downloaded = fixture
        .client
        .download_record_attachment("applications", RECORD_ID, SLOT, Some("auditor"))
        .await
        .unwrap()
        .value;
    assert_eq!(downloaded.as_bytes(), PDF);
    assert_eq!(downloaded.media_type(), "application/pdf");
    assert_eq!(
        downloaded.representation_digest().unwrap().as_str(),
        repr_digest(PDF)
    );
    for label in ["mismatched", "missing", "repeated"] {
        let refusal = fixture
            .client
            .download_record_attachment("applications", RECORD_ID, SLOT, None)
            .await
            .expect_err(label);
        let BaseRegistryClientError::Protocol { failure, .. } = refusal else {
            panic!("a {label} digest must be a protocol refusal")
        };
        assert_eq!(
            failure,
            BRegProtocolFailure::RepresentationDigest,
            "{label}"
        );
    }
    assert!(matches!(
        fixture
            .client
            .download_record_attachment("applications", RECORD_ID, SLOT, None)
            .await,
        Err(BaseRegistryClientError::Problem { .. })
    ));
    for (route, record, slot) in [
        ("applications", "not-a-record", SLOT),
        ("applications", RECORD_ID, "../evidence"),
        ("applications", RECORD_ID, "Evidence"),
        ("applications/other", RECORD_ID, SLOT),
    ] {
        assert!(matches!(
            fixture
                .client
                .download_record_attachment(route, record, slot, None)
                .await,
            Err(BaseRegistryClientError::InvalidRequest { .. })
        ));
    }
    let requests = fixture.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 5, "invalid identifiers never reach HTTP");
    assert_eq!(requests[0].method, "GET");
    assert_eq!(
        requests[0].uri,
        format!("/tenant/base/v1/records/applications/{RECORD_ID}/attachments/{SLOT}?accessProfile=auditor")
    );
    assert_eq!(requests[0].accept.as_deref(), Some("*/*"));
    assert_eq!(
        requests[0].authorization.as_deref(),
        Some("Bearer attachment-boundary-token")
    );
    assert_eq!(
        requests[1].uri,
        format!("/tenant/base/v1/records/applications/{RECORD_ID}/attachments/{SLOT}")
    );
}
