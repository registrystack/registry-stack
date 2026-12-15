// SPDX-License-Identifier: Apache-2.0

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode},
    routing::{get, post},
    Router,
};
use registry_discovery_client::{
    DiscoveryClient, DiscoveryClientConfig, DiscoveryClientError, DiscoveryProblem,
    EvidenceTypeResolveRequest, ServiceFilters,
};
use registry_platform_httpsec::TraceContext;
use std::net::Ipv4Addr;
use tokio::{net::TcpListener, sync::mpsc};

const SEARCH: &str = "00-33333333333333333333333333333333-4444444444444444-00";
const RESOLVE: &str = "00-55555555555555555555555555555555-6666666666666666-01";

fn inbound(parent: &'static str) -> TraceContext {
    let mut headers = HeaderMap::new();
    headers.insert("traceparent", HeaderValue::from_static(parent));
    headers.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
    TraceContext::from_inbound(&headers).unwrap()
}

fn assert_trace(headers: HeaderMap, expected: Option<&str>) {
    assert!(!headers.contains_key("tracestate"));
    let mut parents = headers.get_all("traceparent").iter();
    assert_eq!(
        parents.next().map(|value| value.to_str().unwrap()),
        expected
    );
    assert!(parents.next().is_none());
}

#[tokio::test]
async fn trace_context_is_isolated_across_search_and_resolution() {
    let fixtures: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/http-responses.json")).unwrap();
    let problem = fixtures
        .iter()
        .find(|row| row["name"] == "reworded-title")
        .unwrap();
    let response = (
        StatusCode::BAD_REQUEST,
        [
            (
                "content-type",
                problem["mediaType"].as_str().unwrap().to_owned(),
            ),
            (
                "traceparent",
                problem["traceparents"][0].as_str().unwrap().to_owned(),
            ),
        ],
        problem["body"].as_str().unwrap().to_owned(),
    );
    let capture = |sender: mpsc::UnboundedSender<HeaderMap>| {
        let response = response.clone();
        move |headers: HeaderMap| async move {
            sender.send(headers).unwrap();
            response
        }
    };
    let (search, mut searches) = mpsc::unbounded_channel();
    let (resolve, mut resolutions) = mpsc::unbounded_channel();
    let app = Router::new()
        .route("/v1/services", get(capture(search)))
        .route("/v1/evidence-types/resolve", post(capture(resolve)));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = DiscoveryClient::new(DiscoveryClientConfig::new_without_peer_policy(
        base.parse().unwrap(),
    ))
    .unwrap();
    let first = client.with_trace_context(Some(&inbound(SEARCH)));
    let second = client.with_trace_context(Some(&inbound(RESOLVE)));
    let cleared = second.with_trace_context(None);
    let request = || EvidenceTypeResolveRequest {
        requirement_id: "urn:example:requirement".into(),
        jurisdiction: None,
    };
    let (searched, resolved) = tokio::join!(
        first.search_services(ServiceFilters::default()),
        second.resolve_evidence_types(request()),
    );
    let (default_search, cleared_resolution) = tokio::join!(
        client.search_services(ServiceFilters::default()),
        cleared.resolve_evidence_types(request()),
    );
    for error in [
        searched.unwrap_err(),
        resolved.unwrap_err(),
        default_search.unwrap_err(),
        cleared_resolution.unwrap_err(),
    ] {
        assert_eq!(
            error,
            DiscoveryClientError::Problem {
                status: 400,
                problem: DiscoveryProblem::InvalidRequest,
            }
        );
    }
    assert_trace(searches.try_recv().unwrap(), Some(SEARCH));
    assert_trace(resolutions.try_recv().unwrap(), Some(RESOLVE));
    assert_trace(searches.try_recv().unwrap(), None);
    assert_trace(resolutions.try_recv().unwrap(), None);
    assert!(searches.is_empty() && resolutions.is_empty());
    server.abort();
}
