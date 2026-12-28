// SPDX-License-Identifier: Apache-2.0
//! The file of a review result: what is sent, and what is refused on arrival.
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use registry_casework_client::*;
use serde_json::json;
use url::Url;

const TRACE: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
const REPORT: &[u8] = b"%PDF-1.7 seed test report";

fn reference(content: &[u8]) -> ReviewResultFile {
    serde_json::from_value(json!({
        "documentId": Uuid::from_u128(11),
        "versionId": Uuid::from_u128(12),
        "digest": ContentDigest::for_bytes(content),
        "mediaType": "application/pdf",
        "byteSize": content.len(),
    }))
    .unwrap()
}

fn answer(status: StatusCode, media_type: &'static str, body: impl Into<Bytes>) -> Response {
    (
        status,
        [("content-type", media_type), ("traceparent", TRACE)],
        body.into(),
    )
        .into_response()
}

async fn client(app: Router) -> CaseworkClient {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/tenant/")).unwrap(),
    ))
    .unwrap()
}

#[tokio::test]
async fn an_attached_file_carries_its_own_type_length_and_digest() {
    let seen: Arc<Mutex<Vec<(HeaderMap, Bytes)>>> = Arc::default();
    let record = seen.clone();
    let task_file = json!({"file": reference(REPORT), "status": "pending", "later": true});
    let read = task_file.to_string();
    let app = Router::new().route(
        "/tenant/v1/review-tasks/{id}/file",
        get(move || async move { answer(StatusCode::OK, "application/json", read) })
            .put(move |headers: HeaderMap, body: Bytes| async move {
                record.lock().unwrap().push((headers, body));
                answer(StatusCode::OK, "application/json", task_file.to_string())
            })
            .delete(|| async { (StatusCode::NO_CONTENT, [("traceparent", TRACE)]) }),
    );
    let client = client(app).await;
    let token = BearerToken::new("staff-token").unwrap();
    let auth = || CaseworkAuth::new(&token, "staff");
    let task = Uuid::from_u128(1);

    let attached = client
        .attach_review_task_file(auth(), task, "application/pdf", REPORT.to_vec())
        .await
        .unwrap();
    assert_eq!(attached.value.file, reference(REPORT));
    assert_eq!(attached.value.status, ReviewTaskFileStatus::Pending);
    assert_eq!(
        client.review_task_file(auth(), task).await.unwrap().value,
        attached.value
    );
    client.remove_review_task_file(auth(), task).await.unwrap();

    let slot: registry_casework_client::ReviewFileSlot =
        serde_json::from_value(json!({"field":"pages","index":1})).unwrap();
    client
        .attach_review_task_file_at(
            auth(),
            task,
            Some(&slot),
            "application/pdf",
            REPORT.to_vec(),
        )
        .await
        .unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen[1].0["registry-review-file-field"], "pages");
    assert_eq!(seen[1].0["registry-review-file-index"], "1");
    assert!(!seen[0].0.contains_key("registry-review-file-field"));
    let (headers, body) = &seen[0];
    assert_eq!(body.as_ref(), REPORT);
    assert_eq!(headers["content-type"], "application/pdf");
    assert_eq!(headers["content-length"], REPORT.len().to_string().as_str());
    assert_eq!(
        headers["registry-content-digest"],
        ContentDigest::for_bytes(REPORT).as_str()
    );
}

#[tokio::test]
async fn an_answer_about_other_bytes_is_not_taken_for_the_file_sent() {
    let other = json!({"file": reference(b"another report"), "status": "ready"}).to_string();
    let client = client(Router::new().route(
        "/tenant/v1/review-tasks/{id}/file",
        axum::routing::put(
            move || async move { answer(StatusCode::OK, "application/json", other) },
        ),
    ))
    .await;
    let token = BearerToken::new("staff-token").unwrap();
    let error = client
        .attach_review_task_file(
            CaseworkAuth::new(&token, "staff"),
            Uuid::from_u128(1),
            "application/pdf",
            REPORT.to_vec(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        CaseworkClientError::Protocol {
            failure: CaseworkProtocolFailure::Body,
            ..
        }
    ));
}

#[tokio::test]
async fn an_upload_is_sent_once_even_when_its_outcome_is_unknown() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let client = client(Router::new().route(
        "/tenant/v1/review-tasks/{id}/file",
        axum::routing::put(move || async move {
            count.fetch_add(1, Ordering::SeqCst);
            answer(StatusCode::SERVICE_UNAVAILABLE, "text/plain", "down")
        }),
    ))
    .await;
    let token = BearerToken::new("staff-token").unwrap();
    client
        .attach_review_task_file(
            CaseworkAuth::new(&token, "staff"),
            Uuid::from_u128(1),
            "application/pdf",
            REPORT.to_vec(),
        )
        .await
        .unwrap_err();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_opened_file_is_released_only_when_it_is_the_one_named() {
    let client = client(
        Router::new()
            .route(
                "/tenant/v1/review-tasks/{id}/file/content",
                get(|| async { answer(StatusCode::OK, "application/pdf", REPORT) }),
            )
            .route(
                "/tenant/v1/review-tasks/{id}/context/file",
                get(|| async { answer(StatusCode::OK, "application/pdf", REPORT) }),
            )
            .route(
                "/tenant/v1/review-requests/{id}/result/file",
                get(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers["registry-review-file-version"],
                        reference(REPORT).version_id.to_string()
                    );
                    answer(StatusCode::OK, "application/pdf", REPORT)
                }),
            ),
    )
    .await;
    let token = BearerToken::new("caller-token").unwrap();
    let id = Uuid::from_u128(1);
    let named = reference(REPORT);
    let held = client
        .open_review_task_file(CaseworkAuth::new(&token, "staff"), id, &named)
        .await
        .unwrap();
    assert_eq!(held.value, REPORT);
    let shown = client
        .open_review_task_context_file(CaseworkAuth::new(&token, "staff"), id, &named)
        .await
        .unwrap();
    assert_eq!(shown.value, REPORT);
    let settled = client
        .open_review_result_file(CaseworkAuth::new(&token, "requester"), id, &named)
        .await
        .unwrap();
    assert_eq!(settled.value, REPORT);

    let mut same_length = REPORT.to_vec();
    same_length[0] ^= 1;
    let mut other_type = named.clone();
    other_type.media_type = "image/png".into();
    for (file, expected) in [
        (reference(&same_length), CaseworkProtocolFailure::Body),
        (other_type, CaseworkProtocolFailure::MediaType),
    ] {
        let error = client
            .open_review_result_file(CaseworkAuth::new(&token, "requester"), id, &file)
            .await
            .unwrap_err();
        assert!(
            matches!(error, CaseworkClientError::Protocol { failure, .. } if failure == expected)
        );
    }
}

#[tokio::test]
async fn an_empty_file_and_a_malformed_type_are_refused_before_io() {
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        Url::parse("http://127.0.0.1:1/").unwrap(),
    ))
    .unwrap();
    let token = BearerToken::new("staff-token").unwrap();
    for (media_type, content) in [
        ("application/pdf", Vec::new()),
        ("", REPORT.to_vec()),
        ("application/pdf\r\nx: y", REPORT.to_vec()),
    ] {
        let error = client
            .attach_review_task_file(
                CaseworkAuth::new(&token, "staff"),
                Uuid::from_u128(1),
                media_type,
                content,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, CaseworkClientError::InvalidRequest { .. }));
    }
}

#[tokio::test]
async fn applicant_reply_and_upload_require_the_exact_supplement() {
    let request = Uuid::from_u128(101);
    let id = Uuid::from_u128(102);
    let prompt = json!({"requestId":request,"followupId":id,"question":"note","prompt":"Attach a note",
      "optional":false,"input":{"type":"file","maximumBytes":512,"mediaTypes":["application/pdf"]},
      "askedAt":"2026-01-03T08:30:00Z"});
    let file = reference(REPORT);
    let attached = json!({"status":"ready","file":file});
    let reply = json!({"type":"file","file":file});
    let mut wrong = prompt.clone();
    wrong["reply"] = reply.clone();
    wrong["repliedAt"] = json!("2026-01-03T08:31:00Z");
    wrong["requestId"] = json!(Uuid::from_u128(103));
    let app = Router::new()
        .route(
            "/tenant/v1/review-requests/{request}/follow-ups",
            get(move || async move {
                answer(
                    StatusCode::OK,
                    "application/json",
                    json!({"items":[prompt]}).to_string(),
                )
            }),
        )
        .route(
            "/tenant/v1/review-requests/{request}/follow-ups/{id}/file",
            axum::routing::put(move |headers: HeaderMap, content: Bytes| async move {
                assert_eq!(
                    headers["registry-content-digest"],
                    ContentDigest::for_bytes(REPORT).as_str()
                );
                assert_eq!(content.as_ref(), REPORT);
                answer(StatusCode::OK, "application/json", attached.to_string())
            }),
        )
        .route(
            "/tenant/v1/review-requests/{request}/follow-ups/{id}/reply",
            axum::routing::post(move |headers: HeaderMap| async move {
                assert_eq!(headers["idempotency-key"], "answer");
                answer(StatusCode::OK, "application/json", wrong.to_string())
            }),
        );
    let client = client(app).await;
    let token = BearerToken::new("person-token").unwrap();
    let auth = || CaseworkAuth::new(&token, "initiator");
    let page = client.applicant_followups(auth(), request).await.unwrap();
    let question = &page.value.items[0];
    assert_eq!(question.followup_id, id);
    let uploaded = client
        .attach_supplement(auth(), question, "application/pdf", REPORT.to_vec())
        .await
        .unwrap();
    assert_eq!(uploaded.value.file, file);
    let supplied: FollowUpReply = serde_json::from_value(reply).unwrap();
    assert!(matches!(
        client
            .reply_followup(auth(), question, "answer", &supplied)
            .await,
        Err(CaseworkClientError::Protocol { .. })
    ));
}

#[tokio::test]
async fn mismatched_correction_parent_is_refused_even_for_an_exact_new_filing() {
    let parent = Uuid::from_u128(101);
    let policy = json!({"id":"check","version":"1","digest":ContentDigest::for_bytes(b"policy")});
    let subject = json!({"source":"registry","type":"record","id":"one","version":"2","digest":ContentDigest::for_bytes(b"two")});
    let previous = json!({"resultId":Uuid::from_u128(102),"submissionDigest":ContentDigest::for_bytes(b"previous")});
    let input: ReviewCorrection = serde_json::from_value(json!({"previous":previous,"request":{
        "subject":subject,"policy":policy,"work":{"procedure":"filing","step":"check","round":2},
        "firstSubmittedAt":"2026-01-03T08:30:00Z","requesterReference":"ref-2",
        "initiator":{"issuer":"https://issuer.test","principalClaim":"sub","subject":"applicant"},
        "context":{"mode":"submitted","snapshot":{"entry":"two"}}
    }}))
    .unwrap();
    let digest = submission_digest("registry", "registry", &input.request).unwrap();
    let mut wrong = previous.clone();
    wrong["requestId"] = json!(Uuid::from_u128(104));
    let body = json!({"previous":wrong,"accepted":{"requestId":Uuid::from_u128(105),"subject":subject,
        "policy":policy,"submissionDigest":digest}});
    let app = Router::new().route(
        "/tenant/v1/review-requests/{request}/successors",
        axum::routing::post(move || async move {
            (
                [("registry-review-producer", "registry")],
                answer(StatusCode::CREATED, "application/json", body.to_string()),
            )
        }),
    );
    let client = client(app).await;
    let token = BearerToken::new("producer-token").unwrap();
    let auth = CaseworkAuth::new(&token, "producer");
    assert!(matches!(
        client
            .create_or_recover_successor(auth, parent, "correct", &input, &digest)
            .await,
        Err(CaseworkClientError::Protocol { .. })
    ));
}
