// SPDX-License-Identifier: Apache-2.0

//! The operator routes and the readiness probe against a scripted
//! stand-in: the request each method sends, the refusals it makes before
//! any request, the closed views it reads, and the current generation a
//! generation conflict names.

mod support;

use axum::http::{Method, StatusCode};
use registry_documents_client::{
    type_uri, DocumentsClientConfig, DocumentsClientError, DocumentsProtocolFailure,
    JobFailureClass, OperatorActionRequest, OperatorReasonCode, OperatorReference, PageRequest,
    ProblemCode, WorkState,
};
use support::*;

const EVENT_ID: &str = "1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
const DELIVERY_ID: &str = "document-ready";
const OPERATOR_REFERENCE: &str = "OPS-1042";

fn config(url: &url::Url) -> DocumentsClientConfig {
    DocumentsClientConfig::new_without_peer_policy(url.clone())
}

fn action(generation: u64) -> OperatorActionRequest {
    OperatorActionRequest {
        expected_generation: generation,
        reason_code: OperatorReasonCode::DependencyRestored,
        operator_reference: Some(OperatorReference::parse(OPERATOR_REFERENCE).unwrap()),
    }
}

fn job_json(state: &str) -> serde_json::Value {
    let mut job = serde_json::json!({
        "versionId": VERSION_ID,
        "documentId": DOCUMENT_ID,
        "policyId": "birth-certificate",
        "state": state,
        "generation": 2,
        "attempt": 8,
        "updatedAt": "2026-10-22T08:10:00Z",
    });
    if state == "dead-lettered" {
        job["failureClass"] = "attempts-exhausted".into();
        job["deadLetteredAt"] = "2026-10-22T08:10:00Z".into();
    }
    job
}

fn erasure_json(state: &str) -> serde_json::Value {
    let mut job = job_json(state);
    job["dueAt"] = "2026-10-22T08:00:00Z".into();
    job
}

fn delivery_json(state: &str) -> serde_json::Value {
    let mut delivery = serde_json::json!({
        "eventId": EVENT_ID,
        "deliveryId": DELIVERY_ID,
        "hookId": DELIVERY_ID,
        "trigger": "document-version.ready",
        "destinationId": "owning-system-events",
        "policyId": "birth-certificate",
        "state": state,
        "generation": 1,
        "attempt": 2,
        "createdAt": "2026-10-22T08:05:00Z",
        "updatedAt": "2026-10-22T08:10:00Z",
    });
    if state == "dead-lettered" {
        delivery["failureClass"] = "attempts-exhausted".into();
        delivery["deadLetteredAt"] = "2026-10-22T08:10:00Z".into();
    }
    delivery
}

fn page_json(item: serde_json::Value, next: Option<&str>) -> String {
    let mut page = serde_json::json!({ "items": [item] });
    if let Some(cursor) = next {
        page["nextCursor"] = cursor.into();
    }
    page.to_string()
}

fn assert_read(sent: &Captured, path: &str, query: Option<&str>) {
    assert_eq!(sent.method, Method::GET);
    assert_eq!(sent.uri.path(), format!("{PREFIX}{path}"));
    assert_eq!(sent.uri.query(), query);
    assert_eq!(sent.headers["authorization"], format!("Bearer {TOKEN}"));
    assert_eq!(sent.headers["accept"], "application/json");
    assert!(sent.body.is_empty());
}

fn assert_action(sent: &Captured, path: &str, generation: u64) {
    assert_eq!(sent.method, Method::POST);
    assert_eq!(sent.uri.path(), format!("{PREFIX}{path}"));
    assert_eq!(sent.uri.query(), None);
    assert_eq!(sent.headers["authorization"], format!("Bearer {TOKEN}"));
    assert_eq!(sent.headers["accept"], "application/json");
    assert_eq!(sent.headers["content-type"], "application/json");
    assert_eq!(sent.headers["idempotency-key"], IDEMPOTENCY_KEY);
    let body: serde_json::Value = serde_json::from_slice(&sent.body).expect("a JSON body");
    assert_eq!(
        body,
        serde_json::json!({
            "expectedGeneration": generation,
            "reasonCode": "dependency-restored",
            "operatorReference": OPERATOR_REFERENCE,
        })
    );
}

#[tokio::test]
async fn each_operator_list_reads_one_filtered_page_of_its_closed_views() {
    let (url, script, server) = serve(vec![
        Answer::json(
            StatusCode::OK,
            page_json(job_json("dead-lettered"), Some("next-1")),
        ),
        Answer::json(StatusCode::OK, page_json(erasure_json("pending"), None)),
        Answer::json(
            StatusCode::OK,
            page_json(delivery_json("dead-lettered"), None),
        ),
    ])
    .await;
    let client = client(config(&url));
    let page = PageRequest {
        cursor: Some("opaque-cursor".to_owned()),
        limit: Some(25),
    };

    let verification = client
        .verification_jobs(&token(), Some(WorkState::DeadLettered), &page)
        .await
        .expect("a verification page");
    assert_eq!(verification.trace_id, TRACE_ID);
    assert_eq!(verification.value.next_cursor.as_deref(), Some("next-1"));
    let job = &verification.value.items[0];
    assert_eq!(job.version_id, VERSION_ID);
    assert_eq!(job.state, WorkState::DeadLettered);
    assert_eq!(job.generation, 2);
    assert_eq!(job.failure_class, Some(JobFailureClass::AttemptsExhausted));

    let erasure = client
        .erasure_jobs(&token(), None, &PageRequest::default())
        .await
        .expect("an erasure page");
    assert_eq!(erasure.value.items[0].state, WorkState::Pending);
    assert_eq!(erasure.value.next_cursor, None);

    let hooks = client
        .hook_deliveries(&token(), Some(WorkState::Expired), &PageRequest::default())
        .await
        .expect("a hook delivery page");
    assert_eq!(hooks.value.items[0].event_id, EVENT_ID);
    assert_eq!(
        hooks.value.items[0].failure_class.as_deref(),
        Some("attempts-exhausted")
    );

    let sent = script.observations();
    assert_eq!(sent.len(), 3);
    assert_read(
        &sent[0],
        "/v1/operator/verification-jobs",
        Some("cursor=opaque-cursor&limit=25&state=dead-lettered"),
    );
    assert_read(&sent[1], "/v1/operator/erasure-jobs", None);
    assert_read(
        &sent[2],
        "/v1/operator/hook-deliveries",
        Some("state=expired"),
    );
    server.abort();
}

#[tokio::test]
async fn each_operator_item_read_names_its_item_in_the_path() {
    let (url, script, server) = serve(vec![
        Answer::json(StatusCode::OK, job_json("pending").to_string()),
        Answer::json(StatusCode::OK, erasure_json("dead-lettered").to_string()),
        Answer::json(StatusCode::OK, delivery_json("expired").to_string()),
    ])
    .await;
    let client = client(config(&url));
    let job = client
        .verification_job(&token(), VERSION_ID)
        .await
        .expect("a verification job");
    assert_eq!(job.value.state, WorkState::Pending);
    let erasure = client
        .erasure_job(&token(), VERSION_ID)
        .await
        .expect("an erasure job");
    assert_eq!(
        erasure.value.due_at.as_deref(),
        Some("2026-10-22T08:00:00Z")
    );
    let delivery = client
        .hook_delivery(&token(), EVENT_ID, DELIVERY_ID)
        .await
        .expect("a hook delivery");
    assert_eq!(delivery.value.state, WorkState::Expired);

    let sent = script.observations();
    assert_read(
        &sent[0],
        &format!("/v1/operator/verification-jobs/{VERSION_ID}"),
        None,
    );
    assert_read(
        &sent[1],
        &format!("/v1/operator/erasure-jobs/{VERSION_ID}"),
        None,
    );
    assert_read(
        &sent[2],
        &format!("/v1/operator/hook-deliveries/{EVENT_ID}/{DELIVERY_ID}"),
        None,
    );
    server.abort();
}

#[tokio::test]
async fn each_operator_action_posts_its_generation_reason_code_and_reference_under_the_key() {
    let (url, script, server) = serve(vec![
        Answer::json(StatusCode::OK, job_json("pending").to_string()),
        Answer::json(StatusCode::OK, job_json("expired").to_string()),
        Answer::json(StatusCode::OK, erasure_json("pending").to_string()),
        Answer::Problem(ProblemCode::OperatorErasureDiscardRefused, None),
        Answer::json(StatusCode::OK, delivery_json("pending").to_string()),
        Answer::json(StatusCode::OK, delivery_json("expired").to_string()),
    ])
    .await;
    let client = client(config(&url));
    let key = IDEMPOTENCY_KEY;

    let replayed = client
        .replay_verification_job(&token(), key, VERSION_ID, &action(2))
        .await
        .expect("a replayed job");
    assert_eq!(replayed.value.state, WorkState::Pending);
    let discarded = client
        .discard_verification_job(&token(), key, VERSION_ID, &action(3))
        .await
        .expect("a discarded job");
    assert_eq!(discarded.value.state, WorkState::Expired);
    let erasure = client
        .replay_erasure_job(&token(), key, VERSION_ID, &action(4))
        .await
        .expect("a replayed erasure");
    assert_eq!(erasure.value.state, WorkState::Pending);
    let refused = client
        .discard_erasure_job(&token(), key, VERSION_ID, &action(5))
        .await
        .expect_err("an owed erasure is never discarded");
    assert!(
        matches!(
            refused,
            DocumentsClientError::Problem {
                status: 409,
                code: ProblemCode::OperatorErasureDiscardRefused,
                current_generation: None,
                ..
            }
        ),
        "{refused:?}"
    );
    assert!(!refused.is_outcome_unknown());
    let delivery = client
        .replay_hook_delivery(&token(), key, EVENT_ID, DELIVERY_ID, &action(6))
        .await
        .expect("a replayed delivery");
    assert_eq!(delivery.value.state, WorkState::Pending);
    let delivery = client
        .discard_hook_delivery(&token(), key, EVENT_ID, DELIVERY_ID, &action(7))
        .await
        .expect("a discarded delivery");
    assert_eq!(delivery.value.state, WorkState::Expired);

    let sent = script.observations();
    assert_eq!(sent.len(), 6);
    let jobs = format!("/v1/operator/verification-jobs/{VERSION_ID}");
    let erasures = format!("/v1/operator/erasure-jobs/{VERSION_ID}");
    let hooks = format!("/v1/operator/hook-deliveries/{EVENT_ID}/{DELIVERY_ID}");
    assert_action(&sent[0], &format!("{jobs}/replay"), 2);
    assert_action(&sent[1], &format!("{jobs}/discard"), 3);
    assert_action(&sent[2], &format!("{erasures}/replay"), 4);
    assert_action(&sent[3], &format!("{erasures}/discard"), 5);
    assert_action(&sent[4], &format!("{hooks}/replay"), 6);
    assert_action(&sent[5], &format!("{hooks}/discard"), 7);
    server.abort();
}

#[tokio::test]
async fn a_malformed_item_key_or_action_is_refused_before_any_request() {
    let (url, script, server) = serve(vec![]).await;
    let client = client(config(&url));
    let refused = |result: Result<_, DocumentsClientError>| {
        matches!(result, Err(DocumentsClientError::InvalidRequest { .. }))
    };
    for id in ["", "not-a-uuid", &VERSION_ID.to_ascii_uppercase()] {
        assert!(refused(
            client.verification_job(&token(), id).await.map(|_| ())
        ));
        assert!(refused(client.erasure_job(&token(), id).await.map(|_| ())));
        assert!(refused(
            client
                .hook_delivery(&token(), id, DELIVERY_ID)
                .await
                .map(|_| ())
        ));
        assert!(refused(
            client
                .replay_verification_job(&token(), IDEMPOTENCY_KEY, id, &action(1))
                .await
                .map(|_| ())
        ));
    }
    for delivery in ["", "Document-Ready", "a/b", "has space"] {
        assert!(refused(
            client
                .hook_delivery(&token(), EVENT_ID, delivery)
                .await
                .map(|_| ())
        ));
        assert!(refused(
            client
                .discard_hook_delivery(&token(), IDEMPOTENCY_KEY, EVENT_ID, delivery, &action(1))
                .await
                .map(|_| ())
        ));
    }
    for key in ["", "with space", &"k".repeat(257)] {
        assert!(refused(
            client
                .discard_verification_job(&token(), key, VERSION_ID, &action(1))
                .await
                .map(|_| ())
        ));
    }
    for request in [
        action(0),
        OperatorActionRequest {
            expected_generation: 1,
            reason_code: OperatorReasonCode::Other,
            operator_reference: None,
        },
    ] {
        assert!(refused(
            client
                .replay_erasure_job(&token(), IDEMPOTENCY_KEY, VERSION_ID, &request)
                .await
                .map(|_| ())
        ));
    }
    // The refusal names the member the caller must add.
    for reason_code in [OperatorReasonCode::Other, OperatorReasonCode::Incident] {
        let unreferenced = OperatorActionRequest {
            expected_generation: 1,
            reason_code,
            operator_reference: None,
        };
        match client
            .discard_hook_delivery(
                &token(),
                IDEMPOTENCY_KEY,
                EVENT_ID,
                DELIVERY_ID,
                &unreferenced,
            )
            .await
        {
            Err(DocumentsClientError::InvalidRequest { reason }) => {
                assert!(reason.contains("operatorReference"), "{reason}");
            }
            other => panic!("expected an invalid request, got {other:?}"),
        }
    }
    for limit in [0, 101] {
        let page = PageRequest {
            cursor: None,
            limit: Some(limit),
        };
        assert!(refused(
            client
                .hook_deliveries(&token(), None, &page)
                .await
                .map(|_| ())
        ));
    }
    assert!(script.observations().is_empty());
    server.abort();
}

/// The exact problem the runtime renders for a generation conflict, with
/// `current` as its `currentGeneration` when one is given.
fn mismatch(current: Option<serde_json::Value>, code: ProblemCode) -> Answer {
    let mut document = serde_json::json!({
        "type": type_uri(code.code()),
        "title": code.title(),
        "status": code.http_status(),
        "detail": code.detail(),
        "code": code.code(),
        "traceId": TRACE_ID,
    });
    if let Some(current) = current {
        document["currentGeneration"] = current;
    }
    Answer::Raw(
        StatusCode::from_u16(code.http_status()).expect("problem status"),
        "application/problem+json",
        document.to_string().into_bytes(),
    )
}

#[tokio::test]
async fn a_generation_conflict_names_the_item_s_current_generation() {
    let (url, _script, server) = serve(vec![
        mismatch(
            Some(serde_json::json!(4)),
            ProblemCode::OperatorGenerationMismatch,
        ),
        mismatch(None, ProblemCode::OperatorGenerationMismatch),
        mismatch(
            Some(serde_json::json!(0)),
            ProblemCode::OperatorGenerationMismatch,
        ),
        mismatch(
            Some(serde_json::json!("4")),
            ProblemCode::OperatorGenerationMismatch,
        ),
        mismatch(
            Some(serde_json::json!(4)),
            ProblemCode::OperatorNotDeadLettered,
        ),
    ])
    .await;
    let client = client(config(&url));
    let conflict = client
        .replay_verification_job(&token(), IDEMPOTENCY_KEY, VERSION_ID, &action(3))
        .await
        .expect_err("a stale generation");
    assert!(
        matches!(
            conflict,
            DocumentsClientError::Problem {
                status: 409,
                code: ProblemCode::OperatorGenerationMismatch,
                current_generation: Some(4),
                trace_id: Some(ref trace),
            } if trace == TRACE_ID
        ),
        "{conflict:?}"
    );
    assert!(!conflict.is_outcome_unknown());

    // A conflict that does not name a usable generation, and a generation
    // on any other problem, are not the pinned contract.
    for _ in 0..4 {
        let error = client
            .replay_verification_job(&token(), IDEMPOTENCY_KEY, VERSION_ID, &action(3))
            .await
            .expect_err("an invalid problem");
        assert!(
            matches!(
                error,
                DocumentsClientError::Protocol {
                    status: 409,
                    failure: DocumentsProtocolFailure::Problem,
                    ..
                }
            ),
            "{error:?}"
        );
    }
    server.abort();
}

#[tokio::test]
async fn an_operator_view_with_a_malformed_member_is_refused() {
    let mut broken = job_json("pending");
    broken["generation"] = "a generation that is no number".into();
    let (url, _script, server) =
        serve(vec![Answer::json(StatusCode::OK, broken.to_string())]).await;
    let error = client(config(&url))
        .verification_job(&token(), VERSION_ID)
        .await
        .expect_err("a malformed view");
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
async fn ready_answers_while_the_store_is_ready_and_names_the_refusal_otherwise() {
    let (url, script, server) = serve(vec![
        Answer::json(StatusCode::OK, r#"{"status":"ready"}"#),
        Answer::Problem(ProblemCode::ServiceUnavailable, None),
    ])
    .await;
    let client = client(config(&url));
    let ready = client.ready().await.expect("ready");
    assert_eq!(ready.trace_id, TRACE_ID);
    let error = client.ready().await.expect_err("not ready");
    assert!(
        matches!(
            error,
            DocumentsClientError::Problem {
                status: 503,
                code: ProblemCode::ServiceUnavailable,
                ..
            }
        ),
        "{error:?}"
    );
    let sent = script.observations();
    assert_eq!(sent[0].method, Method::GET);
    assert_eq!(sent[0].uri.path(), format!("{PREFIX}/ready"));
    assert!(!sent[0].headers.contains_key("authorization"));
    server.abort();
}
