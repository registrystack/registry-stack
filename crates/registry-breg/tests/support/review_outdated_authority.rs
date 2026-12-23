// SPDX-License-Identifier: Apache-2.0
//! A review authority of an earlier release does not know every member BReg
//! sends. It stores nothing, so the hand-off waits for its upgrade.
use super::*;

/// What Casework answers to a request with a member it does not know. Its own
/// test `an_unknown_member_refusal_is_the_recorded_one` holds this file to the
/// answer of the service.
const UNKNOWN_MEMBER_REFUSAL: &str =
    include_str!("../../../registry-review-client/tests/fixtures/unknown-member-refusal.json");

async fn earlier_release(
    State(refused): State<Arc<Mutex<Vec<Value>>>>,
    Json(request): Json<Value>,
) -> Response {
    assert!(
        request.get("firstSubmittedAt").is_some(),
        "the recorded answer names a member BReg sends"
    );
    refused.lock().unwrap().push(request);
    let answer: Value = serde_json::from_str(UNKNOWN_MEMBER_REFUSAL).unwrap();
    let mut response =
        Response::builder().status(u16::try_from(answer["status"].as_u64().unwrap()).unwrap());
    for (name, value) in answer["headers"].as_object().unwrap() {
        response = response.header(name, value.as_str().unwrap());
    }
    response
        .body(axum::body::Body::from(answer["body"].to_string()))
        .unwrap()
}

#[tokio::test]
async fn a_hand_off_waits_for_the_upgrade_of_an_authority_that_does_not_know_a_member() {
    let authority = Authority::start(false, true).await;
    let fixture = fixture(&authority).await;
    let id = submitted(&fixture, "outdated-authority-canary").await;
    let refused = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/v1/review-requests", post(earlier_release))
        .with_state(refused.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let earlier = ReviewClient::new(ReviewClientConfig::new_without_peer_policy(
        endpoint.parse().unwrap(),
    ))
    .unwrap();
    let logs = CapturedDiagnosticLogs::default();
    let token = BearerToken::new(OUTGOING_TOKEN).unwrap();

    // Before the upgrade every attempt is refused, and the hand-off waits.
    for attempt in 1..=2 {
        assert!(run_one_submission(
            &fixture.pool,
            AUTHORITY,
            &earlier,
            "producer",
            &token,
            30,
            &fixture.mutations,
        )
        .with_subscriber(logs.subscriber_with_max_level(tracing::Level::DEBUG))
        .await
        .unwrap());
        let waiting = job(&fixture, id).await;
        assert_eq!(waiting["state"], "uncertain");
        assert_eq!(waiting["error"], "remote-outdated");
        assert_eq!(waiting["attempts"], attempt);
        assert!(waiting["lease"].is_null());
        assert!(waiting["binding"].is_null());
        let status = review_status(&fixture, id).await;
        assert_eq!(status["handoff"], json!({"state":"pending"}));
        let pace: bool = fixture
            .database
            .admin
            .query_one(
                "SELECT next_attempt_at=updated_at+interval '5 seconds'
                   FROM registry_internal.registry_proposal_review_submissions
                  WHERE proposal_id=$1",
                &[&id],
            )
            .await
            .unwrap()
            .get(0);
        assert!(pace, "the pace of every uncertain hand-off");
        due_now(&fixture, id).await;
    }
    server.abort();
    assert!(refused_request_events(&fixture, id).await.is_empty());

    // The operator reads why it waits and what ends it, and no value.
    let output = logs.text();
    let warnings = output
        .lines()
        .filter(|line| line.contains("remote-outdated") && line.contains("\"level\":\"WARN\""))
        .collect::<Vec<_>>();
    assert_eq!(warnings.len(), 2);
    for warning in warnings {
        assert!(
            warning.contains(
                "does not know or cannot read a member of the request; \
                 check that the review authority is not older than BReg"
            ),
            "{warning}"
        );
    }
    for canary in [
        OUTGOING_TOKEN,
        "outdated-authority-canary",
        &id.to_string(),
        &endpoint,
        "After",
    ] {
        assert!(!output.contains(canary));
    }

    // After the upgrade the same request is accepted, once.
    let accepted = run_one_submission(
        &fixture.pool,
        AUTHORITY,
        &authority.client,
        "producer",
        &token,
        30,
        &fixture.mutations,
    )
    .await
    .unwrap();
    assert!(accepted);
    let delivered = job(&fixture, id).await;
    assert_eq!(delivered["state"], "accepted");
    assert!(delivered["error"].is_null());
    let creates = authority.state.creates.lock().unwrap().clone();
    assert_eq!(creates.len(), 1);
    for request in refused.lock().unwrap().iter() {
        assert_eq!(request, &json!(creates[0].1));
    }
    fixture.finish().await;
}

/// Waiting ends where it ends for every hand-off nobody accepted.
#[tokio::test]
async fn a_hand_off_to_an_outdated_authority_ends_at_the_recovery_deadline() {
    let authority = Authority::start(false, true).await;
    let fixture = fixture(&authority).await;
    let id = submitted(&fixture, "outdated-authority-deadline").await;
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET state='uncertain',attempt_count=1,last_error_code='remote-outdated',
                    recovery_deadline=transaction_timestamp()-interval '1 second'
              WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    assert!(!run_one_submission(
        &fixture.pool,
        AUTHORITY,
        &authority.client,
        "producer",
        &BearerToken::new(OUTGOING_TOKEN).unwrap(),
        30,
        &fixture.mutations,
    )
    .await
    .unwrap());
    assert!(run_review_authority_once_for_test(
        &fixture.pool,
        &authority.registry,
        &fixture.mutations
    )
    .await
    .unwrap());
    let ended = job(&fixture, id).await;
    assert_eq!(ended["state"], "failed");
    assert_eq!(ended["error"], "submission-recovery-expired");
    assert!(authority.state.creates.lock().unwrap().is_empty());
    fixture.finish().await;
}

async fn due_now(fixture: &client_http::ClientFixture, id: Uuid) {
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET next_attempt_at=transaction_timestamp()-interval '1 second'
              WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
}
