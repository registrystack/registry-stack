// SPDX-License-Identifier: Apache-2.0

//! Every Document Store route against a scripted stand-in: the request each
//! method sends, the refusals it makes before any request, the answer bounds
//! it holds, and the digest check a download must pass before any byte
//! reaches the caller.

mod support;

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::http::{Method, StatusCode};
use bytes::Bytes;
use registry_documents_client::{
    ActorKind, CustodianRef, Digest, DocumentLabel, DocumentStatus, DocumentsClientConfig,
    DocumentsClientError, DocumentsProtocolFailure, ExternalId, GrantState, GranteeRef,
    IssueGrantRequest, PageRequest, ProblemCode, ReservationView, ReserveDocumentRequest,
    Settlement, TransportKind, UploadBody,
};
use support::*;

fn config(url: &url::Url) -> DocumentsClientConfig {
    DocumentsClientConfig::new_without_peer_policy(url.clone())
}

fn reservation_request() -> ReserveDocumentRequest {
    ReserveDocumentRequest {
        policy_id: "birth-certificate".to_owned(),
        custodian: Some(CustodianRef {
            sign_in_issuer: None,
            subject: ExternalId::new("citizen-0001").expect("fixture subject"),
        }),
        expected_digest: Digest::new(content_digest()).expect("fixture digest"),
        length: CONTENT.len() as u64,
        media_type: MEDIA_TYPE.to_owned(),
        issuing_institution: None,
        label: Some(DocumentLabel::new("Birth certificate").expect("fixture label")),
        party: None,
    }
}

fn grant_request() -> IssueGrantRequest {
    IssueGrantRequest {
        version_id: VERSION_ID.to_owned(),
        grantee: GranteeRef {
            issuer: None,
            subject: ExternalId::new("clerk-0001").expect("fixture subject"),
            kind: ActorKind::Human,
            sign_in_issuer: None,
        },
        expiry_hours: Some(24),
    }
}

fn reservation() -> ReservationView {
    serde_json::from_value(reservation_json()).expect("fixture reservation")
}

fn expected_digest() -> Digest {
    Digest::new(content_digest()).expect("fixture digest")
}

fn page_json(items: serde_json::Value, next: Option<&str>) -> String {
    let mut page = serde_json::json!({ "items": items });
    if let Some(cursor) = next {
        page["nextCursor"] = serde_json::Value::from(cursor);
    }
    page.to_string()
}

fn assert_bearer_json(captured: &Captured) {
    assert_eq!(captured.headers["authorization"], format!("Bearer {TOKEN}"));
    assert_eq!(captured.headers["accept"], "application/json");
}

#[tokio::test]
async fn reserve_posts_the_reservation_under_the_deployment_prefix_with_its_key() {
    let (url, script, server) = serve(vec![Answer::json(
        StatusCode::CREATED,
        reservation_json().to_string(),
    )])
    .await;
    let complete = client(config(&url))
        .reserve_document(&token(), IDEMPOTENCY_KEY, &reservation_request())
        .await
        .expect("a reservation");
    assert_eq!(complete.trace_id, TRACE_ID);
    assert_eq!(complete.value.document.id, DOCUMENT_ID);
    assert_eq!(complete.value.document.party, None);
    assert_eq!(
        complete.value.document.version.status,
        DocumentStatus::AwaitingContent
    );

    let observations = script.observations();
    assert_eq!(observations.len(), 1);
    let sent = &observations[0];
    assert_eq!(sent.method, Method::POST);
    assert_eq!(sent.uri.path(), format!("{PREFIX}/v1/documents"));
    assert_eq!(sent.uri.query(), None);
    assert_bearer_json(sent);
    assert_eq!(sent.headers["content-type"], "application/json");
    assert_eq!(sent.headers["idempotency-key"], IDEMPOTENCY_KEY);
    let body: serde_json::Value = serde_json::from_slice(&sent.body).expect("a JSON body");
    assert_eq!(body["expectedDigest"], content_digest());
    assert_eq!(body["length"], CONTENT.len());
    assert_eq!(body["mediaType"], MEDIA_TYPE);
    assert!(body.get("party").is_none());
    assert_eq!(
        body,
        serde_json::to_value(reservation_request()).expect("the request as JSON")
    );
    server.abort();
}

#[tokio::test]
async fn reservation_and_read_preserve_the_party() {
    let party = "ab5d6e7f-8b9c-4d5e-9f60-1a2b3c4d5e6f";
    let mut request = reservation_request();
    request.party = Some(party.to_owned());
    let mut reserved = reservation_json();
    reserved["document"]["party"] = party.into();
    let (url, script, server) = serve(vec![
        Answer::json(StatusCode::CREATED, reserved.to_string()),
        Answer::json(StatusCode::OK, reserved["document"].to_string()),
    ])
    .await;
    let client = client(config(&url));
    let reservation = client
        .reserve_document(&token(), IDEMPOTENCY_KEY, &request)
        .await
        .expect("a reservation for a party");
    let body: serde_json::Value =
        serde_json::from_slice(&script.observations()[0].body).expect("a JSON body");
    assert_eq!(body["party"], party);
    assert_eq!(reservation.value.document.party.as_deref(), Some(party));

    let read = client
        .document(&token(), &reservation.value.document.id)
        .await
        .expect("the reserved document");
    assert_eq!(read.value.party.as_deref(), Some(party));
    server.abort();
}

#[tokio::test]
async fn a_malformed_idempotency_key_is_refused_before_any_request() {
    let (url, script, server) = serve(vec![]).await;
    let client = client(config(&url));
    let too_long = "k".repeat(257);
    for key in ["", "with space", "caf\u{e9}", too_long.as_str()] {
        let reserve = client
            .reserve_document(&token(), key, &reservation_request())
            .await
            .expect_err("the key is refused");
        assert!(
            matches!(reserve, DocumentsClientError::InvalidRequest { .. }),
            "{key:?}: {reserve:?}"
        );
        let grant = client
            .issue_grant(&token(), key, DOCUMENT_ID, &grant_request())
            .await
            .expect_err("the key is refused");
        assert!(
            matches!(grant, DocumentsClientError::InvalidRequest { .. }),
            "{key:?}: {grant:?}"
        );
    }
    let longest = "k".repeat(128);
    assert!(matches!(
        client
            .reserve_document(&token(), &longest, &reservation_request())
            .await,
        Err(DocumentsClientError::Protocol { status: 418, .. })
    ));
    assert_eq!(script.observations().len(), 1);
    server.abort();
}

#[tokio::test]
async fn an_identifier_that_is_not_a_lowercase_uuid_is_refused_before_any_request() {
    let (url, script, server) = serve(vec![]).await;
    let client = client(config(&url));
    let upper = DOCUMENT_ID.to_ascii_uppercase();
    for id in ["", "../documents", "not-a-uuid", upper.as_str(), "6f1c2a51"] {
        let outcomes = [
            client.document(&token(), id).await.err(),
            client
                .document_grants(&token(), id, &PageRequest::default())
                .await
                .err(),
            client.revoke_grant(&token(), id).await.err(),
            client.request_erasure(&token(), id).await.err(),
            client
                .issue_grant(&token(), IDEMPOTENCY_KEY, id, &grant_request())
                .await
                .err(),
            client
                .download_content(&token(), id, VERSION_ID, &expected_digest())
                .await
                .err(),
            client
                .download_content(&token(), DOCUMENT_ID, id, &expected_digest())
                .await
                .err(),
        ];
        for outcome in outcomes {
            assert!(
                matches!(outcome, Some(DocumentsClientError::InvalidRequest { .. })),
                "{id:?}: {outcome:?}"
            );
        }
    }
    assert!(script.observations().is_empty());
    server.abort();
}

#[tokio::test]
async fn list_documents_sends_the_cursor_as_given_and_reads_one_page() {
    let next = "opaque/cursor=+value";
    let (url, script, server) = serve(vec![
        Answer::json(
            StatusCode::OK,
            page_json(serde_json::json!([document_json()]), Some(next)),
        ),
        Answer::json(StatusCode::OK, page_json(serde_json::json!([]), None)),
    ])
    .await;
    let client = client(config(&url));
    let first = client
        .list_documents(&token(), &PageRequest::default())
        .await
        .expect("a first page");
    assert_eq!(first.value.items.len(), 1);
    assert_eq!(first.value.next_cursor.as_deref(), Some(next));
    // One page per call: the next cursor is the caller's to pass back.
    assert_eq!(script.observations().len(), 1);

    let second = client
        .list_documents(
            &token(),
            &PageRequest {
                cursor: first.value.next_cursor.clone(),
                limit: Some(10),
            },
        )
        .await
        .expect("a second page");
    assert!(second.value.items.is_empty());
    assert_eq!(second.value.next_cursor, None);

    let observations = script.observations();
    assert_eq!(observations.len(), 2);
    for sent in &observations {
        assert_eq!(sent.method, Method::GET);
        assert_eq!(sent.uri.path(), format!("{PREFIX}/v1/documents"));
        assert_bearer_json(sent);
        assert!(sent.headers.get("idempotency-key").is_none());
    }
    assert_eq!(observations[0].uri.query(), None);
    let pairs: Vec<(String, String)> =
        url::form_urlencoded::parse(observations[1].uri.query().expect("a query").as_bytes())
            .into_owned()
            .collect();
    assert_eq!(
        pairs,
        vec![
            ("cursor".to_owned(), next.to_owned()),
            ("limit".to_owned(), "10".to_owned()),
        ]
    );
    server.abort();
}

#[tokio::test]
async fn a_page_limit_outside_the_contract_is_refused_before_any_request() {
    let (url, script, server) = serve(vec![]).await;
    let client = client(config(&url));
    for limit in [0, 101] {
        let page = PageRequest {
            cursor: None,
            limit: Some(limit),
        };
        for outcome in [
            client.list_documents(&token(), &page).await.err(),
            client.received_grants(&token(), &page).await.err(),
            client
                .document_grants(&token(), DOCUMENT_ID, &page)
                .await
                .err(),
        ] {
            assert!(
                matches!(outcome, Some(DocumentsClientError::InvalidRequest { .. })),
                "{limit}: {outcome:?}"
            );
        }
    }
    assert!(script.observations().is_empty());
    server.abort();
}

#[tokio::test]
async fn document_reads_one_document_by_its_identifier() {
    let (url, script, server) = serve(vec![Answer::json(
        StatusCode::OK,
        document_json().to_string(),
    )])
    .await;
    let complete = client(config(&url))
        .document(&token(), DOCUMENT_ID)
        .await
        .expect("a document");
    assert_eq!(complete.value.version.id, VERSION_ID);
    assert_eq!(complete.value.party, None);
    let sent = &script.observations()[0];
    assert_eq!(sent.method, Method::GET);
    assert_eq!(
        sent.uri.path(),
        format!("{PREFIX}/v1/documents/{DOCUMENT_ID}")
    );
    assert_bearer_json(sent);
    server.abort();
}

fn assert_typed_problem(error: &DocumentsClientError, status: u16, code: ProblemCode) {
    let DocumentsClientError::Problem {
        status: actual_status,
        code: actual_code,
        current_generation: None,
        trace_id,
    } = error
    else {
        panic!("expected a typed problem, got {error:?}");
    };
    assert_eq!(*actual_status, status);
    assert_eq!(*actual_code, code);
    assert_eq!(trace_id.as_deref(), Some(TRACE_ID));
}

#[tokio::test]
async fn a_typed_problem_on_a_document_route_is_its_code() {
    let (url, _script, server) =
        serve(vec![Answer::Problem(ProblemCode::ResourceNotFound, None)]).await;
    let error = client(config(&url))
        .document(&token(), DOCUMENT_ID)
        .await
        .expect_err("a refusal");
    assert_typed_problem(&error, 404, ProblemCode::ResourceNotFound);
    assert!(!error.is_outcome_unknown());
    server.abort();
}

#[tokio::test]
async fn a_mandate_refusal_is_explicit_on_list_and_concealed_on_download() {
    let (url, script, server) = serve(vec![
        Answer::Problem(ProblemCode::MandateRefused, None),
        Answer::Problem(ProblemCode::ResourceNotFound, None),
    ])
    .await;
    let client = client(config(&url));
    let list = client
        .list_documents(&token(), &PageRequest::default())
        .await
        .expect_err("a refused mandate");
    assert_typed_problem(&list, 403, ProblemCode::MandateRefused);
    assert_eq!(ProblemCode::MandateRefused.code(), "mandate.refused");
    let download = client
        .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
        .await
        .expect_err("a concealed document");
    assert_typed_problem(&download, 404, ProblemCode::ResourceNotFound);
    assert_eq!(script.observations().len(), 2);
    server.abort();
}

#[tokio::test]
async fn list_read_and_download_return_a_typed_mandate_outage() {
    let unavailable = Answer::Problem(ProblemCode::MandateUnavailable, Some("5"));
    let (url, script, server) = serve(vec![unavailable; 3]).await;
    let client = client(config(&url));
    for error in [
        client
            .list_documents(&token(), &PageRequest::default())
            .await
            .expect_err("list unavailable"),
        client
            .document(&token(), DOCUMENT_ID)
            .await
            .expect_err("read unavailable"),
        client
            .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
            .await
            .expect_err("download unavailable"),
    ] {
        assert_typed_problem(&error, 503, ProblemCode::MandateUnavailable);
    }
    assert_eq!(
        ProblemCode::MandateUnavailable.code(),
        "mandate.unavailable"
    );
    assert_eq!(script.observations().len(), 3);
    server.abort();
}

/// A body that yields its content in small chunks and reports no size, so
/// the client cannot buffer it into a known length before sending.
struct Chunked {
    remaining: Vec<Bytes>,
}

impl http_body::Body for Chunked {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if self.remaining.is_empty() {
            return Poll::Ready(None);
        }
        let chunk = self.remaining.remove(0);
        Poll::Ready(Some(Ok(http_body::Frame::data(chunk))))
    }
}

#[tokio::test]
async fn upload_streams_the_reserved_content_with_the_reserved_type_and_length() {
    let mut finalized = document_json();
    finalized["version"]["status"] = "pending".into();
    finalized["version"]["finalizedAt"] = "2026-10-22T08:01:00Z".into();
    let (url, script, server) =
        serve(vec![Answer::json(StatusCode::OK, finalized.to_string())]).await;
    let body = UploadBody::wrap(Chunked {
        remaining: CONTENT.chunks(5).map(Bytes::copy_from_slice).collect(),
    });
    let complete = client(config(&url))
        .upload_content(&token(), &reservation(), body)
        .await
        .expect("an uploaded version");
    assert_eq!(complete.value.version.status, DocumentStatus::Pending);

    let observations = script.observations();
    assert_eq!(observations.len(), 1);
    let sent = &observations[0];
    assert_eq!(sent.method, Method::PUT);
    assert_eq!(
        sent.uri.path(),
        format!("{PREFIX}/v1/uploads/{UPLOAD_ID}/content")
    );
    assert_bearer_json(sent);
    assert_eq!(sent.headers["content-type"], MEDIA_TYPE);
    assert_eq!(sent.headers["content-length"], CONTENT.len().to_string());
    assert!(sent.headers.get("transfer-encoding").is_none());
    assert!(sent.headers.get("idempotency-key").is_none());
    assert_eq!(sent.body.as_ref(), CONTENT);
    server.abort();
}

#[tokio::test]
async fn an_upload_that_cannot_match_its_reservation_is_refused_before_any_request() {
    let (url, script, server) = serve(vec![]).await;
    let client = client(config(&url));

    let short = client
        .upload_content(&token(), &reservation(), UploadBody::from(&CONTENT[1..]))
        .await
        .expect_err("the in-memory length disagrees with the reservation");
    assert!(
        matches!(short, DocumentsClientError::InvalidRequest { .. }),
        "{short:?}"
    );

    for path in [
        "/v1/uploads/not-a-uuid/content".to_owned(),
        format!("/v1/uploads/{UPLOAD_ID}"),
        format!("/v1/documents/{UPLOAD_ID}/content"),
        format!("https://elsewhere.example/uploads/{UPLOAD_ID}/content"),
    ] {
        let mut elsewhere = reservation();
        elsewhere.upload_path = path.clone();
        let error = client
            .upload_content(&token(), &elsewhere, UploadBody::from(CONTENT))
            .await
            .expect_err("the upload path names no upload");
        assert!(
            matches!(error, DocumentsClientError::InvalidRequest { .. }),
            "{path}: {error:?}"
        );
    }

    let mut unsendable = reservation();
    unsendable.document.version.media_type = "application/pdf\r\nx-injected: 1".to_owned();
    let error = client
        .upload_content(&token(), &unsendable, UploadBody::from(CONTENT))
        .await
        .expect_err("the media type is not a header value");
    assert!(
        matches!(error, DocumentsClientError::InvalidRequest { .. }),
        "{error:?}"
    );

    assert!(script.observations().is_empty());
    server.abort();
}

#[tokio::test]
async fn an_upload_the_service_refuses_is_its_typed_code() {
    let (url, _script, server) = serve(vec![Answer::Problem(
        ProblemCode::UploadDigestMismatch,
        None,
    )])
    .await;
    let error = client(config(&url))
        .upload_content(&token(), &reservation(), UploadBody::from(CONTENT))
        .await
        .expect_err("a refusal");
    assert!(
        matches!(
            error,
            DocumentsClientError::Problem {
                status: 422,
                code: ProblemCode::UploadDigestMismatch,
                ..
            }
        ),
        "{error:?}"
    );
    server.abort();
}

/// A transfer is held to the attempt timeout plus its transfer deadline,
/// not to the attempt timeout alone, so content still arriving within the
/// runtime's deadline is not cut off by the client.
#[tokio::test]
async fn an_upload_or_a_download_is_allowed_its_transfer_deadline() {
    let mut finalized = document_json();
    finalized["version"]["status"] = "pending".into();
    finalized["version"]["finalizedAt"] = "2026-10-22T08:01:00Z".into();
    let slow = |answer| Answer::Slow(STALLED_ATTEMPT_TIMEOUT * 5 / 4, Box::new(answer));
    let (url, script, server) = serve(vec![
        slow(Answer::json(StatusCode::OK, finalized.to_string())),
        slow(Answer::content(CONTENT)),
        Answer::Stall,
    ])
    .await;
    let client = client(
        config(&url)
            .with_attempt_timeout(STALLED_ATTEMPT_TIMEOUT)
            .with_transfer_deadline(Duration::from_secs(30), Duration::from_millis(1)),
    );
    client
        .upload_content(&token(), &reservation(), UploadBody::from(CONTENT))
        .await
        .expect("the upload answers within its transfer deadline");
    client
        .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
        .await
        .expect("the download arrives within its transfer deadline");
    // Any other route keeps the attempt timeout.
    let read = client
        .document(&token(), DOCUMENT_ID)
        .await
        .expect_err("a read is held to the attempt timeout");
    assert!(
        matches!(
            read,
            DocumentsClientError::Transport {
                kind: TransportKind::Timeout
            }
        ),
        "{read:?}"
    );
    assert_eq!(script.observations().len(), 3);
    server.abort();
}

#[tokio::test]
async fn a_transfer_past_its_transfer_deadline_times_out() {
    let slow = |answer| Answer::Slow(Duration::from_secs(5), Box::new(answer));
    let (url, _script, server) = serve(vec![
        slow(Answer::json(StatusCode::OK, document_json().to_string())),
        slow(Answer::content(CONTENT)),
    ])
    .await;
    let client = client(
        config(&url)
            .with_attempt_timeout(Duration::from_millis(200))
            .with_transfer_deadline(Duration::from_millis(300), Duration::from_millis(1)),
    );
    let upload = client
        .upload_content(&token(), &reservation(), UploadBody::from(CONTENT))
        .await
        .expect_err("the upload outlasts its transfer deadline");
    let download = client
        .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
        .await
        .expect_err("the download outlasts its transfer deadline");
    for error in [upload, download] {
        assert!(
            matches!(
                error,
                DocumentsClientError::Transport {
                    kind: TransportKind::Timeout
                }
            ),
            "{error:?}"
        );
    }
    server.abort();
}

#[tokio::test]
async fn download_returns_content_only_after_its_digest_matches() {
    let (url, script, server) = serve(vec![Answer::content(CONTENT)]).await;
    let complete = client(config(&url))
        .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
        .await
        .expect("verified content");
    assert_eq!(complete.trace_id, TRACE_ID);
    assert_eq!(complete.value.media_type, MEDIA_TYPE);
    assert_eq!(complete.value.bytes, CONTENT);

    let sent = &script.observations()[0];
    assert_eq!(sent.method, Method::GET);
    assert_eq!(
        sent.uri.path(),
        format!("{PREFIX}/v1/documents/{DOCUMENT_ID}/versions/{VERSION_ID}/content")
    );
    assert_eq!(sent.headers["authorization"], format!("Bearer {TOKEN}"));
    server.abort();
}

#[tokio::test]
async fn a_download_whose_digest_disagrees_hands_the_caller_nothing() {
    let mut tampered = CONTENT.to_vec();
    tampered[0] ^= 0x01;
    for answered in [tampered, CONTENT[..CONTENT.len() - 1].to_vec(), Vec::new()] {
        let (url, _script, server) = serve(vec![Answer::content(&answered)]).await;
        let error = client(config(&url))
            .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
            .await
            .expect_err("the content does not match the digest");
        assert!(
            matches!(
                error,
                DocumentsClientError::Protocol {
                    status: 200,
                    failure: DocumentsProtocolFailure::ContentDigest,
                    ..
                }
            ),
            "{error:?}"
        );
        server.abort();
    }
}

#[tokio::test]
async fn a_download_over_the_configured_bound_is_refused() {
    let (url, _script, server) = serve(vec![Answer::content(CONTENT)]).await;
    let error = client(config(&url).with_maximum_download_bytes(8))
        .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
        .await
        .expect_err("the content exceeds the bound");
    assert!(
        matches!(
            error,
            DocumentsClientError::Transport {
                kind: TransportKind::ResponseTooLarge
            }
        ),
        "{error:?}"
    );
    server.abort();
}

#[tokio::test]
async fn a_download_refused_by_the_service_is_its_typed_code() {
    let (url, _script, server) = serve(vec![Answer::Problem(
        ProblemCode::DocumentVersionNotReleasable,
        None,
    )])
    .await;
    let error = client(config(&url))
        .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
        .await
        .expect_err("a refusal");
    assert!(
        matches!(
            error,
            DocumentsClientError::Problem {
                status: 409,
                code: ProblemCode::DocumentVersionNotReleasable,
                ..
            }
        ),
        "{error:?}"
    );
    server.abort();
}

#[tokio::test]
async fn a_download_refused_to_a_caller_who_sees_the_document_is_the_profile_refusal() {
    // The reserving system owns a document it holds for someone else and
    // may read it, but the runtime refuses it the content.
    let (url, script, server) = serve(vec![Answer::Problem(
        ProblemCode::ProfileNotAuthorized,
        None,
    )])
    .await;
    let error = client(config(&url))
        .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
        .await
        .expect_err("a refusal");
    assert!(
        matches!(
            error,
            DocumentsClientError::Problem {
                status: 403,
                code: ProblemCode::ProfileNotAuthorized,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(!error.is_outcome_unknown());
    assert_eq!(script.observations().len(), 1);
    server.abort();
}

#[tokio::test]
async fn issue_grant_posts_the_grant_with_its_key() {
    let (url, script, server) = serve(vec![Answer::json(
        StatusCode::CREATED,
        grant_json().to_string(),
    )])
    .await;
    let complete = client(config(&url))
        .issue_grant(&token(), IDEMPOTENCY_KEY, DOCUMENT_ID, &grant_request())
        .await
        .expect("a grant");
    assert_eq!(complete.value.id, GRANT_ID);
    assert_eq!(complete.value.state, GrantState::Active);

    let sent = &script.observations()[0];
    assert_eq!(sent.method, Method::POST);
    assert_eq!(
        sent.uri.path(),
        format!("{PREFIX}/v1/documents/{DOCUMENT_ID}/grants")
    );
    assert_bearer_json(sent);
    assert_eq!(sent.headers["content-type"], "application/json");
    assert_eq!(sent.headers["idempotency-key"], IDEMPOTENCY_KEY);
    let body: serde_json::Value = serde_json::from_slice(&sent.body).expect("a JSON body");
    assert_eq!(
        body["grantee"],
        serde_json::json!({ "subject": "clerk-0001", "kind": "human" })
    );
    assert_eq!(
        body,
        serde_json::to_value(grant_request()).expect("the request as JSON")
    );
    server.abort();
}

#[tokio::test]
async fn settling_sends_the_original_key_and_body_and_reads_both_outcomes() {
    let (url, script, server) = serve(vec![
        Answer::json(StatusCode::OK, r#"{"status":"closed"}"#.to_owned()),
        Answer::json(
            StatusCode::OK,
            serde_json::json!({"status":"found","value":grant_json()}).to_string(),
        ),
    ])
    .await;
    let client = client(config(&url));
    let closed = client
        .settle_reservation(&token(), IDEMPOTENCY_KEY, &reservation_request())
        .await
        .expect("a settlement");
    assert_eq!(closed.value, Settlement::Closed);
    let found = client
        .settle_grant(&token(), IDEMPOTENCY_KEY, DOCUMENT_ID, &grant_request())
        .await
        .expect("a settlement");
    assert!(matches!(found.value, Settlement::Found(grant) if grant.id == GRANT_ID));

    let sent = script.observations();
    for (request, path, body) in [
        (
            &sent[0],
            "/v1/document-reservation-settlements".to_owned(),
            serde_json::to_value(reservation_request()),
        ),
        (
            &sent[1],
            format!("/v1/documents/{DOCUMENT_ID}/grant-settlements"),
            serde_json::to_value(grant_request()),
        ),
    ] {
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.uri.path(), format!("{PREFIX}{path}"));
        assert_eq!(request.headers["idempotency-key"], IDEMPOTENCY_KEY);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&request.body).expect("a JSON body"),
            body.expect("the request as JSON")
        );
    }
    server.abort();
}

#[tokio::test]
async fn an_out_of_range_grant_expiry_is_its_typed_code_and_never_resent() {
    let mut request = grant_request();
    request.expiry_hours = Some(0);
    a_refused_grant_is_never_resent(request, ProblemCode::DocumentGrantExpiryOutOfRange).await;
}

#[tokio::test]
async fn an_unknown_recipient_issuer_is_its_typed_code_and_never_resent() {
    let mut request = grant_request();
    request.grantee.issuer = Some(ExternalId::new("https://people.example.org").unwrap());
    let sent =
        a_refused_grant_is_never_resent(request, ProblemCode::DocumentGrantIssuerUnknown).await;
    assert_eq!(sent["grantee"]["issuer"], "https://people.example.org");
}

/// The settlement routes take no GET. A Document Store that has them says so,
/// and an earlier one does not know the path.
#[tokio::test]
async fn an_earlier_document_store_shows_that_it_closes_no_key() {
    for (refusal, closes) in [
        (ProblemCode::RequestMethodNotAllowed, true),
        (ProblemCode::RequestNotFound, false),
    ] {
        let (url, script, server) = serve(vec![Answer::Problem(refusal, None)]).await;
        let found = client(config(&url)).closes_keys(&token()).await.unwrap();
        assert_eq!(found, closes, "{refusal:?}");
        assert_eq!(script.observations().len(), 1);
        server.abort();
    }
    let (url, _, server) = serve(vec![Answer::Problem(
        ProblemCode::AuthenticationRefused,
        None,
    )])
    .await;
    assert!(client(config(&url)).closes_keys(&token()).await.is_err());
    server.abort();
}

async fn a_refused_grant_is_never_resent(
    request: IssueGrantRequest,
    refusal: ProblemCode,
) -> serde_json::Value {
    let (url, script, server) = serve(vec![Answer::Problem(refusal, None)]).await;
    let error = client(config(&url))
        .issue_grant(&token(), IDEMPOTENCY_KEY, DOCUMENT_ID, &request)
        .await
        .expect_err("the grant is refused");
    assert!(
        matches!(
            error,
            DocumentsClientError::Problem {
                status: 422,
                code,
                ..
            } if code == refusal
        ),
        "{error:?}"
    );
    assert!(!error.is_outcome_unknown());
    let sent = script.observations();
    assert_eq!(sent.len(), 1);
    server.abort();
    serde_json::from_slice(&sent[0].body).expect("a JSON body")
}

#[tokio::test]
async fn grant_lists_read_one_page_from_their_routes() {
    let page = page_json(serde_json::json!([grant_json()]), Some("next-grant-page"));
    let (url, script, server) = serve(vec![
        Answer::json(StatusCode::OK, page.clone()),
        Answer::json(StatusCode::OK, page),
    ])
    .await;
    let client = client(config(&url));
    let issued = client
        .document_grants(&token(), DOCUMENT_ID, &PageRequest::default())
        .await
        .expect("a document's grants");
    let received = client
        .received_grants(
            &token(),
            &PageRequest {
                cursor: None,
                limit: Some(100),
            },
        )
        .await
        .expect("the caller's grants");
    assert_eq!(issued.value.items[0].id, GRANT_ID);
    assert_eq!(
        received.value.next_cursor.as_deref(),
        Some("next-grant-page")
    );

    let observations = script.observations();
    assert_eq!(observations.len(), 2);
    assert_eq!(
        observations[0].uri.path(),
        format!("{PREFIX}/v1/documents/{DOCUMENT_ID}/grants")
    );
    assert_eq!(observations[0].uri.query(), None);
    assert_eq!(
        observations[1].uri.path(),
        format!("{PREFIX}/v1/document-grants")
    );
    assert_eq!(observations[1].uri.query(), Some("limit=100"));
    for sent in &observations {
        assert_eq!(sent.method, Method::GET);
        assert_bearer_json(sent);
    }
    server.abort();
}

#[tokio::test]
async fn revoke_grant_deletes_the_grant_without_a_key() {
    let mut revoked = grant_json();
    revoked["state"] = "revoked".into();
    revoked["revokedAt"] = "2026-10-22T08:10:00Z".into();
    let (url, script, server) =
        serve(vec![Answer::json(StatusCode::OK, revoked.to_string())]).await;
    let complete = client(config(&url))
        .revoke_grant(&token(), GRANT_ID)
        .await
        .expect("a revoked grant");
    assert_eq!(complete.value.state, GrantState::Revoked);

    let sent = &script.observations()[0];
    assert_eq!(sent.method, Method::DELETE);
    assert_eq!(
        sent.uri.path(),
        format!("{PREFIX}/v1/document-grants/{GRANT_ID}")
    );
    assert_bearer_json(sent);
    assert!(sent.headers.get("idempotency-key").is_none());
    assert!(sent.body.is_empty());
    server.abort();
}

fn erasure_pending_json() -> serde_json::Value {
    let mut document = document_json();
    document["version"]["status"] = "erasure-pending".into();
    document["version"]["finalizedAt"] = "2026-10-22T08:05:00Z".into();
    document["actions"] = serde_json::json!(["list-shares"]);
    document
}

#[tokio::test]
async fn request_erasure_posts_an_empty_request_without_a_key() {
    let (url, script, server) = serve(vec![Answer::json(
        StatusCode::OK,
        erasure_pending_json().to_string(),
    )])
    .await;
    let complete = client(config(&url))
        .request_erasure(&token(), DOCUMENT_ID)
        .await
        .expect("the document pending erasure");
    assert_eq!(complete.value.id, DOCUMENT_ID);
    assert_eq!(
        complete.value.version.status,
        DocumentStatus::ErasurePending
    );

    let sent = &script.observations()[0];
    assert_eq!(sent.method, Method::POST);
    assert_eq!(
        sent.uri.path(),
        format!("{PREFIX}/v1/documents/{DOCUMENT_ID}/erasure")
    );
    assert_bearer_json(sent);
    assert!(sent.headers.get("idempotency-key").is_none());
    assert!(sent.body.is_empty());
    server.abort();
}

#[tokio::test]
async fn a_repeated_erasure_request_sends_the_same_request_and_reads_the_same_view() {
    let pending = erasure_pending_json().to_string();
    let (url, script, server) = serve(vec![
        Answer::json(StatusCode::OK, pending.clone()),
        Answer::json(StatusCode::OK, pending),
    ])
    .await;
    let client = client(config(&url));
    let first = client
        .request_erasure(&token(), DOCUMENT_ID)
        .await
        .expect("the first request");
    let repeat = client
        .request_erasure(&token(), DOCUMENT_ID)
        .await
        .expect("the repeat");
    assert_eq!(first.value, repeat.value);

    let observations = script.observations();
    assert_eq!(observations.len(), 2);
    for sent in &observations {
        assert_eq!(sent.method, Method::POST);
        assert_eq!(
            sent.uri.path(),
            format!("{PREFIX}/v1/documents/{DOCUMENT_ID}/erasure")
        );
        assert!(sent.headers.get("idempotency-key").is_none());
        assert!(sent.body.is_empty());
    }
    server.abort();
}

#[tokio::test]
async fn an_erasure_request_refused_is_its_typed_code_and_never_resent() {
    for (code, status) in [
        (ProblemCode::ProfileNotAuthorized, 403),
        (ProblemCode::ResourceNotFound, 404),
    ] {
        let (url, script, server) = serve(vec![Answer::Problem(code, None)]).await;
        let error = client(config(&url))
            .request_erasure(&token(), DOCUMENT_ID)
            .await
            .expect_err("a refusal");
        assert!(
            matches!(
                error,
                DocumentsClientError::Problem {
                    status: answered,
                    code: answered_code,
                    current_generation: None,
                    trace_id: Some(ref trace),
                } if answered == status && answered_code == code && trace == TRACE_ID
            ),
            "{error:?}"
        );
        assert!(!error.is_outcome_unknown());
        assert_eq!(script.observations().len(), 1);
        server.abort();
    }
}

#[tokio::test]
async fn an_erasure_answer_that_is_malformed_or_oversized_is_refused_and_never_resent() {
    let mut broken = erasure_pending_json();
    broken["id"] = true.into();
    let (url, script, server) = serve(vec![
        Answer::json(StatusCode::OK, broken.to_string()),
        Answer::json(StatusCode::OK, erasure_pending_json().to_string()),
    ])
    .await;
    let malformed = client(config(&url))
        .request_erasure(&token(), DOCUMENT_ID)
        .await
        .expect_err("an identifier that is no text is refused");
    assert!(
        matches!(
            malformed,
            DocumentsClientError::Protocol {
                status: 200,
                failure: DocumentsProtocolFailure::Body,
                ..
            }
        ),
        "{malformed:?}"
    );
    assert!(malformed.is_outcome_unknown());
    let oversized = client(config(&url).with_maximum_response_bytes(16))
        .request_erasure(&token(), DOCUMENT_ID)
        .await
        .expect_err("the answer exceeds the bound");
    assert!(
        matches!(
            oversized,
            DocumentsClientError::Transport {
                kind: TransportKind::ResponseTooLarge
            }
        ),
        "{oversized:?}"
    );
    assert!(oversized.is_outcome_unknown());
    // One request per call: the client leaves the retry to the caller.
    assert_eq!(script.observations().len(), 2);
    server.abort();
}

#[tokio::test]
async fn policies_reads_the_policy_list() {
    let (url, script, server) = serve(vec![Answer::json(
        StatusCode::OK,
        policies_json().to_string(),
    )])
    .await;
    let complete = client(config(&url))
        .policies(&token())
        .await
        .expect("the policies");
    assert_eq!(complete.value.items[0].id.as_str(), "birth-certificate");

    let sent = &script.observations()[0];
    assert_eq!(sent.method, Method::GET);
    assert_eq!(sent.uri.path(), format!("{PREFIX}/v1/document-policies"));
    assert_eq!(sent.uri.query(), None);
    assert_bearer_json(sent);
    server.abort();
}

#[tokio::test]
async fn a_json_answer_that_is_not_exactly_json_is_a_protocol_failure() {
    let (url, _script, server) = serve(vec![Answer::Raw(
        StatusCode::OK,
        "application/json; charset=utf-8",
        policies_json().to_string().into_bytes(),
    )])
    .await;
    let error = client(config(&url))
        .policies(&token())
        .await
        .expect_err("the media type is not exact");
    assert!(
        matches!(
            error,
            DocumentsClientError::Protocol {
                failure: DocumentsProtocolFailure::MediaType,
                ..
            }
        ),
        "{error:?}"
    );
    server.abort();
}

#[tokio::test]
async fn a_json_answer_that_breaks_the_wire_shape_is_a_protocol_failure() {
    let mut broken = document_json();
    broken["id"] = true.into();
    let (url, _script, server) =
        serve(vec![Answer::json(StatusCode::OK, broken.to_string())]).await;
    let error = client(config(&url))
        .document(&token(), DOCUMENT_ID)
        .await
        .expect_err("an identifier that is no text is refused");
    assert!(
        matches!(
            error,
            DocumentsClientError::Protocol {
                status: 200,
                failure: DocumentsProtocolFailure::Body,
                ..
            }
        ),
        "{error:?}"
    );
    server.abort();
}

#[tokio::test]
async fn a_json_answer_over_the_response_bound_is_refused() {
    let (url, _script, server) = serve(vec![Answer::json(
        StatusCode::OK,
        policies_json().to_string(),
    )])
    .await;
    let error = client(config(&url).with_maximum_response_bytes(16))
        .policies(&token())
        .await
        .expect_err("the answer exceeds the bound");
    assert!(
        matches!(
            error,
            DocumentsClientError::Transport {
                kind: TransportKind::ResponseTooLarge
            }
        ),
        "{error:?}"
    );
    server.abort();
}

#[tokio::test]
async fn an_answer_without_a_trace_is_a_protocol_failure() {
    let (url, _script, server) = serve(vec![
        Answer::Untraced(
            StatusCode::OK,
            "application/json",
            policies_json().to_string().into_bytes(),
        ),
        Answer::Untraced(StatusCode::OK, MEDIA_TYPE, CONTENT.to_vec()),
    ])
    .await;
    let client = client(config(&url));
    for error in [
        client.policies(&token()).await.err(),
        client
            .download_content(&token(), DOCUMENT_ID, VERSION_ID, &expected_digest())
            .await
            .err(),
    ] {
        assert!(
            matches!(
                error,
                Some(DocumentsClientError::Protocol {
                    status: 200,
                    failure: DocumentsProtocolFailure::TraceContext,
                    ..
                })
            ),
            "{error:?}"
        );
    }
    server.abort();
}

#[tokio::test]
async fn a_success_answer_with_the_wrong_status_is_a_protocol_failure() {
    let (url, script, server) = serve(vec![Answer::json(
        StatusCode::OK,
        reservation_json().to_string(),
    )])
    .await;
    let error = client(config(&url))
        .reserve_document(&token(), IDEMPOTENCY_KEY, &reservation_request())
        .await
        .expect_err("a reservation answers 201");
    assert!(
        matches!(
            error,
            DocumentsClientError::Protocol {
                status: 200,
                failure: DocumentsProtocolFailure::Status,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(script.observations().len(), 1);
    server.abort();
}

#[tokio::test]
async fn a_redirect_is_never_followed() {
    let (url, script, server) = serve(vec![Answer::Headers(
        StatusCode::TEMPORARY_REDIRECT,
        vec![("location", "/elsewhere/document-policies")],
    )])
    .await;
    let error = client(config(&url))
        .policies(&token())
        .await
        .expect_err("a redirect is not an answer");
    assert!(
        matches!(
            error,
            DocumentsClientError::Protocol {
                status: 307,
                failure: DocumentsProtocolFailure::Status,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(script.observations().len(), 1);
    server.abort();
}
