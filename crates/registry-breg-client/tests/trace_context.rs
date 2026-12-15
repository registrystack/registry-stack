// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, Method, Uri},
    response::{IntoResponse, Response},
    Json, Router,
};
use registry_breg_client::{
    BRegIdempotencyKey, BRegRecordOptions, BaseRegistryClient, BaseRegistryClientConfig,
    StaticToken,
};
use registry_platform_httpsec::TraceContext;
use serde_json::{json, Value};
use tokio::{net::TcpListener, sync::mpsc};

const ID: &str = "00000000-0000-4000-8000-000000000001";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const READ: &str = "00-11111111111111111111111111111111-2222222222222222-00";
const SUBMIT: &str = "00-33333333333333333333333333333333-4444444444444444-01";

fn inbound(value: &'static str) -> TraceContext {
    let mut headers = HeaderMap::new();
    headers.insert("traceparent", HeaderValue::from_static(value));
    headers.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
    TraceContext::from_inbound(&headers).expect("valid inbound trace")
}

async fn breg(
    State(capture): State<mpsc::UnboundedSender<(Method, HeaderMap)>>,
    method: Method,
    uri: Uri,
    mut headers: HeaderMap,
) -> Response {
    let path = uri.path();
    let proposal = format!("/v1/proposals/{ID}");
    let mut response = if method == Method::GET && path == "/v1/registry" {
        let mut fixture: Value =
            serde_json::from_str(include_str!("fixtures/proposal-response-tolerance.json"))
                .unwrap();
        let mut metadata = fixture["metadata"].take();
        let action = metadata["proposals"]["actions"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|action| action["actionId"] == "correct" && action["accessProfile"] == "reader")
            .expect("reader can access the correct action");
        action["operations"]
            .as_array_mut()
            .unwrap()
            .push(json!("submit"));
        Json(metadata).into_response()
    } else if method == Method::GET && path == proposal {
        Json(json!({
            "id": ID, "actionId": "correct", "actionRevision": DIGEST,
            "submissionVersion": 1, "revision": 2, "state": "draft", "turn": "party",
            "links": {
                "self": {"method":"GET", "path":proposal, "accessProfile":"reader", "operation":"get"},
                "submit": {"method":"POST", "path":format!("{proposal}/submit"),
                    "accessProfile":"reader", "operation":"submit", "ifMatch":"\"condition\""}
            }
        })).into_response()
    } else if method == Method::POST && path == format!("{proposal}/submit") {
        Json(json!({
            "id": ID, "actionId": "correct", "actionRevision": DIGEST,
            "submissionVersion": 1, "revision": 3, "state": "submitted", "turn": "official",
            "effectDigest": DIGEST, "links": {}
        }))
        .into_response()
    } else if method == Method::GET && path == format!("/v1/records/items/{ID}") {
        (
            [
                ("etag", "\"breg-record-000000000001\""),
                ("link", "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/item>; rel=\"describedby\""),
            ],
            Json(json!({
                "meta": {"registryId":"proposal-lookup", "datasetId":"items", "recordTypeId":"item"},
                "data": {"recordId":ID, "revisionId":"4", "domainData":{}}
            })),
        ).into_response()
    } else {
        panic!("unexpected BReg request")
    };
    headers.remove("authorization").expect("configured bearer");
    capture.send((method, headers)).unwrap();
    for (name, value) in [
        (
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
        ("cache-control", "no-store"),
        ("vary", "authorization, accept"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

fn assert_trace(headers: &HeaderMap, expected: Option<&str>) {
    let mut values = headers.get_all("traceparent").iter();
    assert_eq!(
        values.next().map(HeaderValue::as_bytes),
        expected.map(str::as_bytes)
    );
    assert!(values.next().is_none());
    assert!(!headers.contains_key("tracestate"));
}

#[tokio::test]
async fn trace_context_is_scoped_to_concurrent_reads_and_proposal_submission() {
    let (capture, mut requests) = mpsc::unbounded_channel();
    let router = Router::new().fallback(breg).with_state(capture);
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new_without_peer_policy(
            format!("http://{address}/").parse().unwrap(),
        )
        .with_token_provider(Arc::new(StaticToken::new("fixture-token").unwrap())),
    )
    .unwrap();

    client.registry_contract(Some("reader")).await.unwrap();
    assert_trace(&requests.try_recv().unwrap().1, None);

    let read = client.with_trace_context(Some(&inbound(READ)));
    let submit = client.with_trace_context(Some(&inbound(SUBMIT)));
    let metadata = submit
        .registry_contract(Some("reader"))
        .await
        .unwrap()
        .value;
    let binding = metadata.select_proposal_get("reader").unwrap();
    let draft = submit.get_proposal(&binding, ID).await.unwrap().value;
    assert_trace(&requests.try_recv().unwrap().1, Some(SUBMIT));
    assert_trace(&requests.try_recv().unwrap().1, Some(SUBMIT));

    let key = BRegIdempotencyKey::parse("trace-submit").unwrap();
    let attempt = submit
        .prepare_proposal(&draft, "submit", json!({}), &key)
        .unwrap();
    let options = BRegRecordOptions::default();
    let (record, receipt) = tokio::join!(
        read.get_record("items", ID, &options),
        submit.execute_proposal(&attempt)
    );
    record.expect("read target record");
    receipt.expect("submit draft");
    let mut pair = [requests.try_recv().unwrap(), requests.try_recv().unwrap()];
    if pair[0].0 == Method::POST {
        pair.swap(0, 1);
    }
    let [(get, read_headers), (post, submit_headers)] = pair;
    assert_eq!(get, Method::GET);
    assert_eq!(post, Method::POST);
    assert_trace(&read_headers, Some(READ));
    assert_trace(&submit_headers, Some(SUBMIT));

    for unscoped in [&client, &submit.with_trace_context(None)] {
        unscoped.registry_contract(Some("reader")).await.unwrap();
        assert_trace(&requests.try_recv().unwrap().1, None);
    }
    assert!(requests.is_empty());
    server.abort();
}
