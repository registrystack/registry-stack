// SPDX-License-Identifier: Apache-2.0

mod support;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use registry_documents_client::DocumentsClientConfig;
use registry_platform_httpsec::TraceContext;
use support::{client, policies_json, serve, token, Answer, PREFIX, TOKEN, TRACE_ID};

const PARENT: &str = "00-11111111111111111111111111111111-2222222222222222-00";

#[tokio::test]
async fn trace_context_is_scoped_across_authenticated_reads_and_anonymous_probes() {
    let answers = [
        Answer::json(StatusCode::OK, policies_json().to_string()),
        Answer::Headers(StatusCode::OK, vec![]),
        Answer::Headers(StatusCode::OK, vec![]),
    ];
    let (base, script, server) = serve(answers.into_iter().cycle().take(9).collect()).await;
    let client = client(DocumentsClientConfig::new_without_peer_policy(base));
    let mut inbound = HeaderMap::new();
    inbound.insert("traceparent", HeaderValue::from_static(PARENT));
    inbound.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
    let trace = TraceContext::from_inbound(&inbound).unwrap();
    let scoped = client.with_trace_context(Some(&trace));
    let cleared = scoped.with_trace_context(None);

    for scope in [&scoped, &client, &cleared] {
        assert_eq!(scope.policies(&token()).await.unwrap().trace_id, TRACE_ID);
        assert_eq!(scope.health().await.unwrap().trace_id, TRACE_ID);
        assert_eq!(scope.ready().await.unwrap().trace_id, TRACE_ID);
    }
    let requests = script.observations();
    assert_eq!(requests.len(), 9);
    for (group, parent) in requests.chunks_exact(3).zip([Some(PARENT), None, None]) {
        for (request, path) in group
            .iter()
            .zip(["/v1/document-policies", "/health", "/ready"])
        {
            assert_eq!(request.uri.path(), format!("{PREFIX}{path}"));
            let headers = &request.headers;
            if path == "/v1/document-policies" {
                assert_eq!(headers["authorization"], format!("Bearer {TOKEN}"));
            } else {
                assert!(!headers.contains_key("authorization"));
            }
            assert!(!headers.contains_key("tracestate"));
            let mut parents = headers.get_all("traceparent").iter();
            assert_eq!(parents.next().map(|v| v.to_str().unwrap()), parent);
            assert!(parents.next().is_none());
        }
    }
    server.abort();
}
