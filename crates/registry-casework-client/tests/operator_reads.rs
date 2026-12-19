// SPDX-License-Identifier: Apache-2.0
use registry_casework_client::{
    BearerToken, CaseworkAuth, CaseworkClient, CaseworkClientConfig, CaseworkClientError,
    CaseworkProtocolFailure, CompletionDeliveryQuery, CompletionDeliveryState,
    CompletionFailureClass, HumanSourceCredential, OperatorReviewRequestQuery, OperatorReviewState,
    Uuid,
};
use serde_json::{json, Value};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const REQUEST: Uuid = Uuid::from_u128(2);
const EVENT: Uuid = Uuid::from_u128(3);
const WHEN: &str = "2026-11-01T00:00:00Z";

fn client(server: &MockServer) -> CaseworkClient {
    CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        format!("{}/tenant", server.uri()).parse().unwrap(),
    ))
    .unwrap()
}

fn review() -> Value {
    json!({"requestId": REQUEST, "state": "closed", "createdAt": WHEN})
}

fn delivery() -> Value {
    json!({"requestId": REQUEST, "eventId": EVENT, "state": "dead-lettered",
        "lastFailureClass": "delivery_failed", "attempts": 4, "completedAt": WHEN,
        "updatedAt": WHEN})
}

async fn respond(server: &MockServer, route: &str, body: Value) {
    Mock::given(method("GET"))
        .and(path(format!("/tenant/v1/operator/{route}")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "traceparent",
                    "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
                )
                .set_body_json(body),
        )
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn operator_reads_preserve_filters_and_leave_pagination_to_the_caller() {
    let server = MockServer::start().await;
    let client = client(&server);
    let token = BearerToken::new("fixture").unwrap();
    let auth = || CaseworkAuth::new(&token, "operator");
    let mut row = review();
    row["futureField"] = json!("ignored");
    respond(
        &server,
        "review-requests",
        json!({"items": [row], "nextCursor": REQUEST}),
    )
    .await;
    respond(&server, &format!("review-requests/{REQUEST}"), review()).await;
    respond(
        &server,
        "completion-deliveries",
        json!({"items": [delivery()]}),
    )
    .await;
    respond(
        &server,
        &format!("completion-deliveries/{EVENT}"),
        delivery(),
    )
    .await;
    let cursor = Uuid::from_u128(1);
    let reviews = client
        .operator_review_requests(
            auth(),
            &OperatorReviewRequestQuery {
                state: Some(OperatorReviewState::Closed),
                min_age_seconds: Some(300),
                cursor: Some(cursor),
                limit: Some(1),
            },
        )
        .await
        .unwrap()
        .value;
    assert_eq!(reviews.next_cursor, Some(REQUEST));
    let review = client
        .operator_review_request(auth(), REQUEST)
        .await
        .unwrap()
        .value;
    assert_eq!(reviews.items, [review]);
    let deliveries = client
        .completion_deliveries(
            auth(),
            &CompletionDeliveryQuery {
                request_id: Some(REQUEST),
                state: Some(CompletionDeliveryState::DeadLettered),
                min_age_seconds: Some(0),
                cursor: Some(cursor),
                limit: Some(100),
            },
        )
        .await
        .unwrap()
        .value;
    assert_eq!(deliveries.next_cursor, None);
    let event = client
        .completion_delivery(auth(), EVENT)
        .await
        .unwrap()
        .value;
    assert_eq!(
        event.last_failure_class,
        Some(CompletionFailureClass::DeliveryFailed)
    );
    assert_eq!(deliveries.items, [event]);
    let calls = server.received_requests().await.unwrap();
    assert_eq!(calls.len(), 4);
    for call in &calls {
        assert!(call.headers.contains_key("authorization"));
        assert!(!call.headers.contains_key("registry-source-authorization"));
        assert!(!call.headers.contains_key("registry-source-profile"));
    }
    assert_eq!(
        calls[0].url.query().unwrap(),
        format!("state=closed&minAgeSeconds=300&cursor={cursor}&limit=1&accessProfile=operator")
    );
    assert_eq!(calls[1].url.query(), Some("accessProfile=operator"));
    assert_eq!(calls[2].url.query().unwrap(), format!("requestId={REQUEST}&state=dead-lettered&minAgeSeconds=0&cursor={cursor}&limit=100&accessProfile=operator"));
    assert_eq!(calls[3].url.query(), Some("accessProfile=operator"));
}

#[tokio::test]
async fn redelivery_generation_is_only_available_on_exact_dead_letter_details() {
    let token = BearerToken::new("fixture").unwrap();
    let auth = || CaseworkAuth::new(&token, "recovery");
    for (state, generation, valid) in [
        ("dead-lettered", json!(7), true),
        ("dead-lettered", json!(0), false),
        ("dead-lettered", json!(-1), false),
        ("dead-lettered", Value::Null, false),
        ("delivered", json!(7), false),
    ] {
        let server = MockServer::start().await;
        let mut detail = delivery();
        detail["state"] = json!(state);
        detail["redeliveryGeneration"] = generation;
        respond(
            &server,
            &format!("completion-deliveries/{EVENT}"),
            detail.clone(),
        )
        .await;
        let result = client(&server).completion_delivery(auth(), EVENT).await;
        if valid {
            assert_eq!(result.unwrap().value.redelivery_generation, Some(7));
            respond(&server, "completion-deliveries", json!({"items": [detail]})).await;
            assert!(matches!(
                client(&server)
                    .completion_deliveries(auth(), &Default::default())
                    .await,
                Err(CaseworkClientError::Protocol {
                    failure: CaseworkProtocolFailure::Body,
                    ..
                })
            ));
        } else {
            assert!(matches!(
                result,
                Err(CaseworkClientError::Protocol {
                    failure: CaseworkProtocolFailure::Body,
                    ..
                })
            ));
        }
    }
}

#[tokio::test]
async fn operator_reads_reject_source_credentials_and_invalid_pages_before_io() {
    let server = MockServer::start().await;
    let client = client(&server);
    let token = BearerToken::new("fixture").unwrap();
    let auth = || CaseworkAuth::without_profile(&token);
    let source = || auth().with_source_credential(HumanSourceCredential::new(&token, "source"));
    let errors = [
        client
            .operator_review_request(source(), REQUEST)
            .await
            .unwrap_err(),
        client
            .completion_delivery(auth().with_source_profile("source"), EVENT)
            .await
            .unwrap_err(),
        client
            .operator_review_requests(source(), &Default::default())
            .await
            .unwrap_err(),
        client
            .completion_deliveries(source(), &Default::default())
            .await
            .unwrap_err(),
        client
            .operator_review_requests(
                auth(),
                &OperatorReviewRequestQuery {
                    limit: Some(0),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err(),
        client
            .completion_deliveries(
                auth(),
                &CompletionDeliveryQuery {
                    limit: Some(101),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err(),
    ];
    for error in errors {
        assert!(matches!(error, CaseworkClientError::InvalidRequest { .. }));
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn operator_reads_verify_exact_ids_and_page_scope() {
    let server = MockServer::start().await;
    let client = client(&server);
    let token = BearerToken::new("fixture").unwrap();
    let auth = || CaseworkAuth::without_profile(&token);
    let other = Uuid::from_u128(9);
    respond(&server, &format!("review-requests/{other}"), review()).await;
    respond(
        &server,
        &format!("completion-deliveries/{other}"),
        delivery(),
    )
    .await;
    respond(&server, "review-requests", json!({"items": [review()]})).await;
    respond(
        &server,
        "completion-deliveries",
        json!({"items": [delivery()]}),
    )
    .await;
    let errors = [
        client
            .operator_review_request(auth(), other)
            .await
            .unwrap_err(),
        client.completion_delivery(auth(), other).await.unwrap_err(),
        client
            .operator_review_requests(
                auth(),
                &OperatorReviewRequestQuery {
                    state: Some(OperatorReviewState::Reviewing),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err(),
        client
            .completion_deliveries(
                auth(),
                &CompletionDeliveryQuery {
                    request_id: Some(other),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err(),
    ];
    for error in errors {
        assert!(matches!(
            error,
            CaseworkClientError::Protocol {
                failure: CaseworkProtocolFailure::Body,
                ..
            }
        ));
    }
}
