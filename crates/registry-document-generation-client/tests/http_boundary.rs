// SPDX-License-Identifier: Apache-2.0
use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Router,
};
use base64::Engine as _;
use registry_document_generation_client::{
    BearerToken, DocumentGenerationClient, DocumentGenerationClientConfig,
    DocumentGenerationClientError, DocumentTypeFit,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
const TRACE: &str = "1234567890abcdef1234567890abcdef";

async fn fixture(
    State((status, body)): State<(u16, Value)>,
    headers: HeaderMap,
    input: String,
) -> Response {
    assert_eq!(headers["authorization"], "Bearer canary-render-token");
    assert_eq!(headers["accept"], "application/json");
    assert_eq!(
        serde_json::from_str::<Value>(&input).unwrap()["issuedAt"],
        "2026-10-23T00:00:00Z"
    );
    let mut response = (
        StatusCode::from_u16(status).unwrap(),
        Body::from(serde_json::to_vec(&body).unwrap()),
    )
        .into_response();
    response.headers_mut().insert(
        "content-type",
        if status == 200 {
            "application/json"
        } else {
            "application/problem+json"
        }
        .parse()
        .unwrap(),
    );
    response.headers_mut().insert(
        "traceparent",
        format!("00-{TRACE}-1234567890abcdef-01").parse().unwrap(),
    );
    response
}
async fn client(
    status: u16,
    body: Value,
) -> (DocumentGenerationClient, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/v1/render/receipt", post(fixture))
        .with_state((status, body));
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (
        DocumentGenerationClient::new_without_peer_policy(DocumentGenerationClientConfig::new(
            base,
        ))
        .unwrap(),
        task,
    )
}
fn request() -> Value {
    json!({"issuedAt":"2026-10-23T00:00:00Z","data":{"number":"R-1"}})
}
/// A rendered answer, with its labelled digests.
fn rendered(pdf: &[u8], version: &str) -> Value {
    let pdf_hex = hex::encode(Sha256::digest(pdf));
    json!({
        "pdfBase64": base64::engine::general_purpose::STANDARD.encode(pdf),
        "pdfDigest": format!("sha256:{pdf_hex}"),
        "dataDigest": format!("sha256:{}", "0".repeat(64)),
        "documentVersion": version,
        "warnings": [],
    })
}
#[tokio::test]
async fn one_authenticated_document_and_integrity_refusal() {
    let pdf = b"%PDF-fixture";
    let body = rendered(pdf, "receipt v1");
    let (client, task) = client(200, body.clone()).await;
    let result = client
        .render(
            &BearerToken::new("canary-render-token").unwrap(),
            "receipt",
            &request(),
        )
        .await
        .unwrap();
    assert_eq!(result.document_version, "receipt v1");
    assert_eq!(
        result.pdf_digest,
        format!("sha256:{}", hex::encode(Sha256::digest(pdf)))
    );
    assert_eq!(result.data_digest, format!("sha256:{}", "0".repeat(64)));
    task.abort();
    // A member a later server adds is tolerated; the hash checks stay.
    let mut later = body.clone();
    later["laterMember"] = json!(true);
    let (client, task) = self::client(200, later).await;
    assert!(client
        .render(
            &BearerToken::new("canary-render-token").unwrap(),
            "receipt",
            &request()
        )
        .await
        .is_ok());
    task.abort();
    // The PDF digest must match the bytes, and both digests must be
    // labelled; a missing digest is refused.
    let mut refused = Vec::new();
    for (member, value) in [
        ("pdfDigest", json!(format!("sha256:{}", "f".repeat(64)))),
        ("pdfDigest", json!(hex::encode(Sha256::digest(pdf)))),
        ("dataDigest", json!("0".repeat(64))),
    ] {
        let mut changed = body.clone();
        changed[member] = value;
        refused.push(changed);
    }
    for member in ["pdfDigest", "dataDigest"] {
        let mut changed = body.clone();
        changed.as_object_mut().unwrap().remove(member);
        refused.push(changed);
    }
    for changed in refused {
        let (client, task) = self::client(200, changed.clone()).await;
        assert_eq!(
            client
                .render(
                    &BearerToken::new("canary-render-token").unwrap(),
                    "receipt",
                    &request()
                )
                .await
                .unwrap_err()
                .kind,
            "protocol",
            "{changed}"
        );
        task.abort();
    }
}
#[tokio::test]
async fn bounded_product_problem_matches_status_and_trace() {
    let body = json!({"type":"https://render.registrystack.org/problems/unauthorized","title":"unauthorized","status":401,"detail":"Credential refused","code":"document-generation.unauthorized","traceId":TRACE,"pointers":[]});
    let (client, task) = client(401, body.clone()).await;
    let error = client
        .render(
            &BearerToken::new("canary-render-token").unwrap(),
            "receipt",
            &request(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.code.as_deref(),
        Some("document-generation.unauthorized")
    );
    assert_eq!(error.status, Some(401));
    task.abort();
    let mut invalid = body;
    invalid["traceId"] = json!("f".repeat(32));
    let (client, task) = self::client(401, invalid).await;
    assert_eq!(
        client
            .render(
                &BearerToken::new("canary-render-token").unwrap(),
                "receipt",
                &request()
            )
            .await
            .unwrap_err()
            .kind,
        "protocol"
    );
    task.abort();
}

async fn refusal(status: u16, body: Value) -> DocumentGenerationClientError {
    let token = BearerToken::new("canary-render-token").unwrap();
    let (client, task) = client(status, body).await;
    let error = client
        .render(&token, "receipt", &request())
        .await
        .unwrap_err();
    task.abort();
    error
}

#[tokio::test]
async fn acting_for_unsupported_requires_the_render_forbidden_problem() {
    let body = json!({
        "type": "https://render.registrystack.org/problems/forbidden",
        "title": "forbidden",
        "status": 403,
        "detail": "Document Generation does not support acting for a party.",
        "code": "acting-for.unsupported",
        "traceId": TRACE,
    });
    let error = refusal(403, body.clone()).await;
    assert_eq!(error.kind, "problem");
    assert_eq!(error.code.as_deref(), Some("acting-for.unsupported"));
    assert_eq!(error.status, Some(403));
    assert_eq!(error.trace_id.as_deref(), Some(TRACE));
    assert!(!error.is_outcome_unknown());

    assert_eq!(refusal(400, body.clone()).await.kind, "protocol");
    for (status, member, value) in [
        (400, "status", json!(400)),
        (403, "status", json!(400)),
        (403, "title", json!("unsupported")),
        (
            403,
            "type",
            json!("https://render.registrystack.org/problems/unsupported"),
        ),
        (403, "traceId", json!("f".repeat(32))),
        (403, "code", json!("acting-for.unknown")),
        (403, "code", json!("other.forbidden")),
    ] {
        let mut invalid = body.clone();
        invalid[member] = value;
        assert_eq!(refusal(status, invalid).await.kind, "protocol", "{member}");
    }
}

#[tokio::test]
async fn call_context_invalid_requires_the_render_invalid_argument_problem() {
    let body = json!({
        "type": "https://render.registrystack.org/problems/invalid-argument",
        "title": "invalid-argument",
        "status": 400,
        "detail": "canary-detail",
        "code": "call-context.invalid",
        "traceId": TRACE,
    });
    let error = refusal(400, body.clone()).await;
    assert_eq!(error.kind, "problem");
    assert_eq!(error.code.as_deref(), Some("call-context.invalid"));
    assert_eq!(error.status, Some(400));
    assert_eq!(error.trace_id.as_deref(), Some(TRACE));
    assert!(!error.is_outcome_unknown());
    assert!(!format!("{error} {error:?}").contains("canary"));
    assert!(!serde_json::to_string(&error).unwrap().contains("canary"));

    assert_eq!(refusal(403, body.clone()).await.kind, "protocol");
    for (status, member, value) in [
        (403, "status", json!(403)),
        (400, "status", json!(403)),
        (400, "title", json!("invalid")),
        (
            400,
            "type",
            json!("https://render.registrystack.org/problems/invalid"),
        ),
        (400, "traceId", json!("f".repeat(32))),
        (400, "code", json!("call-context.required")),
        (400, "code", json!("acting-for.unsupported")),
    ] {
        let mut invalid = body.clone();
        invalid[member] = value;
        assert_eq!(refusal(status, invalid).await.kind, "protocol", "{member}");
    }
}

#[test]
fn invalid_destination_and_arguments_are_local_and_value_free() {
    let error = DocumentGenerationClient::new_without_peer_policy(
        DocumentGenerationClientConfig::new("http://canary-secret@example.test"),
    )
    .unwrap_err();
    assert!(!format!("{error:?}").contains("canary-secret"));
    for id in ["../receipt", "receipt/other", "receipt?x=1", ""] {
        assert!(DocumentGenerationClient::validate_request(id, &request()).is_err());
    }
    assert!(DocumentGenerationClient::validate_request("receipt", &json!({"data":{}})).is_err());
}

#[test]
fn known_request_refusals_are_local_before_token_acquisition() {
    for value in [
        json!({"issuedAt":"not-a-date","data":{}}),
        json!({"issuedAt":"2026-10-23T00:00:00Z","data":{},"assets":{"../private":"AAAA"}}),
        json!({"issuedAt":"2026-10-23T00:00:00Z","data":{},"assets":{"photo":"not-base64"}}),
        json!({"issuedAt":"2026-10-23T00:00:00Z","data":{},"assets":{"photo":"aGVsbG8="}}),
        json!({"issuedAt":"2026-10-23T00:00:00Z","data":{},"assets":{"photo":42}}),
    ] {
        assert!(
            DocumentGenerationClient::validate_request("receipt", &value).is_err(),
            "known malformed request accepted"
        );
    }
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    png.resize(1024 * 1024, 0);
    let accepted = json!({"issuedAt":"2026-10-23T00:00:00+01:00","data":{},"assets":{"photo":base64::engine::general_purpose::STANDARD.encode(&png)}});
    assert!(
        DocumentGenerationClient::validate_request("receipt", &accepted)
            .unwrap()
            .len()
            > 1024 * 1024
    );
    png.resize(2 * 1024 * 1024 + 1, 0);
    let oversized = json!({"issuedAt":"2026-10-23T00:00:00Z","data":{},"assets":{"photo":base64::engine::general_purpose::STANDARD.encode(&png)}});
    assert!(DocumentGenerationClient::validate_request("receipt", &oversized).is_err());
}

#[tokio::test]
async fn document_version_is_bound_to_the_requested_document_and_unsigned_version() {
    let pdf = b"%PDF-fixture";
    for version in [
        "another v1",
        "receipt v-1",
        "receipt v4294967296",
        "arbitrary",
    ] {
        let body = rendered(pdf, version);
        let (client, task) = client(200, body).await;
        assert_eq!(
            client
                .render(
                    &BearerToken::new("canary-render-token").unwrap(),
                    "receipt",
                    &request()
                )
                .await
                .unwrap_err()
                .kind,
            "protocol"
        );
        task.abort();
    }
}

#[tokio::test]
async fn refused_connection_exposes_transport_kind_and_no_completed_exchange() {
    let closed = registry_platform_testing::RefusingPort::new();
    let client = DocumentGenerationClient::new_without_peer_policy(
        DocumentGenerationClientConfig::new(closed.origin()),
    )
    .unwrap();
    let error = client
        .render(
            &BearerToken::new("canary-render-token").unwrap(),
            "receipt",
            &request(),
        )
        .await
        .unwrap_err();
    let value = serde_json::to_value(error).unwrap();
    assert_eq!(value["transportKind"], "connect");
    assert_eq!(value["outcomeUnknown"], false);
}

#[tokio::test]
async fn incomplete_response_exposes_an_uncertain_exchange_without_retry() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = [0; 4096];
        assert!(socket.read(&mut bytes).await.unwrap() > 0);
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10000\r\ntraceparent: 00-{TRACE}-1234567890abcdef-01\r\nConnection: close\r\n\r\n{{}}" ).as_bytes()).await.unwrap();
    });
    let client = DocumentGenerationClient::new_without_peer_policy(
        DocumentGenerationClientConfig::new(origin),
    )
    .unwrap();
    let error = client
        .render(
            &BearerToken::new("canary-render-token").unwrap(),
            "receipt",
            &request(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind, "transport");
    assert!(error.is_outcome_unknown());
    assert_eq!(
        error.transport_kind,
        Some(registry_document_generation_client::TransportKind::Exchange)
    );
    task.await.unwrap();
}

/// A proxy answers for itself, for example while the service restarts. The
/// caller can tell such an answer from one of the service.
#[tokio::test]
async fn every_answer_outside_the_contract_keeps_its_status() {
    let token = BearerToken::new("canary-render-token").unwrap();
    let package = format!("sha256:{}", "a".repeat(64));
    let trace = format!("00-{TRACE}-1234567890abcdef-01");
    for status in [401, 403, 404, 429, 502, 503, 504, 302, 200] {
        for traced in [false, true] {
            let trace = traced.then(|| trace.clone());
            let page = move || async move {
                let mut response = (
                    StatusCode::from_u16(status).unwrap(),
                    axum::response::Html("canary-page"),
                )
                    .into_response();
                if let Some(trace) = trace {
                    let headers = response.headers_mut();
                    headers.insert("traceparent", trace.parse().unwrap());
                }
                response
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let app = Router::new().fallback(page);
            let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = DocumentGenerationClient::new_without_peer_policy(
                DocumentGenerationClientConfig::new(base),
            )
            .unwrap();
            let rendered = client.render(&token, "receipt", &request()).await;
            let read = client
                .check_document_type(&token, "receipt", 1, "en", &package)
                .await;
            for error in [rendered.unwrap_err(), read.unwrap_err()] {
                assert_eq!(error.kind, "protocol", "{status}");
                assert_eq!(error.status, Some(status));
                assert_eq!((error.code, error.trace_id), (None, None), "{status}");
                assert!(error.is_outcome_unknown(), "{status}");
                assert!(!format!("{error} {error:?}").contains("canary"));
            }
            task.abort();
        }
    }
    // A success of the service itself that does not fit the request.
    let (api, task) = client(200, rendered(b"%PDF-fixture", "receipt v2")).await;
    let error = api
        .render_pinned(&token, "receipt", 1, &package, &request())
        .await
        .unwrap_err();
    assert_eq!((error.kind, error.status), ("protocol", Some(200)));
    assert_eq!(error.trace_id.as_deref(), Some(TRACE));
    task.abort();
}

#[tokio::test]
async fn server_pointer_budget_remains_a_typed_problem() {
    // A 256-character pointer can occupy 1,021 UTF-8 bytes. The real server
    // permits 32 such pointers, so a legitimate refusal exceeds 16 KiB.
    let pointer = format!("/{}", "😀".repeat(255));
    let body = json!({"type":"https://render.registrystack.org/problems/data-invalid","title":"data-invalid","status":400,"detail":"The render request was refused","code":"document-generation.data-invalid","traceId":TRACE,"pointers":vec![pointer;32]});
    assert!(serde_json::to_vec(&body).unwrap().len() > 16 * 1024);
    let (client, task) = client(400, body).await;
    let error = client
        .render(
            &BearerToken::new("canary-render-token").unwrap(),
            "receipt",
            &request(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind, "problem");
    assert_eq!(
        error.code.as_deref(),
        Some("document-generation.data-invalid")
    );
    assert_eq!(error.status, Some(400));
    assert!(!error.is_outcome_unknown());
    task.abort();
}

#[tokio::test]
async fn pinned_render_binds_the_exact_package_version_and_sent_body() {
    let token = BearerToken::new("canary-render-token").unwrap();
    let package = format!("sha256:{}", "a".repeat(64));
    let bytes = DocumentGenerationClient::validate_request("receipt", &request()).unwrap();
    let expected_request = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    let mut body = rendered(b"%PDF-proof", "receipt v1");
    body["packageDigest"] = json!(package);
    body["requestDigest"] = json!(expected_request);
    let (api, task) = client(200, body.clone()).await;
    assert!(api
        .render_pinned(&token, "receipt", 1, &package, &request())
        .await
        .is_ok());
    task.abort();
    for (field, replacement) in [
        ("documentVersion", json!("receipt v2")),
        ("packageDigest", json!(format!("sha256:{}", "b".repeat(64)))),
        ("requestDigest", json!(format!("sha256:{}", "b".repeat(64)))),
        ("requestDigest", Value::Null),
        ("packageDigest", Value::Null),
    ] {
        let mut wrong = body.clone();
        wrong[field] = replacement;
        let (api, task) = client(200, wrong).await;
        assert!(api
            .render_pinned(&token, "receipt", 1, &package, &request())
            .await
            .is_err());
        task.abort();
    }
}

#[tokio::test]
async fn read_the_exact_activated_type_locale_and_package_without_rendering() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/owner/", listener.local_addr().unwrap());
    let app = Router::new().route("/owner/v1/document-types", axum::routing::get(|headers: HeaderMap| async move {
        assert_eq!(headers["authorization"], "Bearer canary-render-token");
        ([("traceparent", format!("00-{TRACE}-1234567890abcdef-01"))],
            axum::Json(json!({"documentTypes":[{"id":"letter","version":3,"labels":["fr","es"]}],"bundleHash":"a".repeat(64)})))
    }));
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = DocumentGenerationClient::new_without_peer_policy(
        DocumentGenerationClientConfig::new(base),
    )
    .unwrap();
    let token = BearerToken::new("canary-render-token").unwrap();
    let digest = format!("sha256:{}", "a".repeat(64));
    let wrong = format!("sha256:{}", "b".repeat(64));
    let other = DocumentTypeFit::OtherPackage {
        served: digest.clone(),
    };
    for (name, version, locale, pin, expected) in [
        ("letter", 3, "fr", &digest, DocumentTypeFit::Active),
        ("notice", 3, "fr", &digest, DocumentTypeFit::NotOffered),
        ("letter", 4, "fr", &digest, DocumentTypeFit::NotOffered),
        ("letter", 3, "en", &digest, DocumentTypeFit::NotOffered),
        ("letter", 3, "fr", &wrong, other.clone()),
        ("notice", 3, "fr", &wrong, other),
    ] {
        assert_eq!(
            client
                .check_document_type(&token, name, version, locale, pin)
                .await
                .unwrap(),
            expected
        );
    }
    task.abort();
}
