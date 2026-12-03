// SPDX-License-Identifier: Apache-2.0
use super::*;

#[tokio::test]
async fn an_unknown_source_form_is_refused_without_recording_an_ask() {
    let idp = MockIdp::start().await;
    let mut project = asks_http_project(&idp);
    project.review_policies[0].context = ReviewContextPolicy::CurrentSource {
        provider: "registry".into(),
        contract: context_contract(),
    };
    let (app, _, source_revoked, _, _, _, database) = app_with_project(&idp, project).await;
    let input = review_request_for_subject("form-ask", "form-ask-ref", &idp.issuer());
    let (created, task) = create_task(&app, &database, &idp, &input).await;
    let headers = |revision, key: &str| {
        vec![
            ("authorization", format!("Bearer {}", reviewer_token(&idp))),
            (SOURCE_PROFILE_HEADER, "reviewer-source".into()),
            (
                SOURCE_AUTHORIZATION_HEADER,
                format!("Bearer {}", source_token_value(&idp)),
            ),
            ("if-match", format!("\"{revision}\"")),
            ("idempotency-key", key.into()),
        ]
    };
    let (status, _, body) = http_json(
        &app,
        "POST",
        with_profile(format!("/v1/review-tasks/{task}/claim"), "staff"),
        &headers(1, "claim-form-task"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

    for (concealed, expected_status, expected_code) in [
        (
            false,
            StatusCode::UNPROCESSABLE_ENTITY,
            "review.ask-form-unknown",
        ),
        (true, StatusCode::NOT_FOUND, "request.not-found"),
    ] {
        source_revoked.store(concealed, Ordering::SeqCst);
        let (status, _, body) = http_json(
            &app,
            "POST",
            with_profile(format!("/v1/review-tasks/{task}/asks"), "staff"),
            &headers(
                2,
                if concealed {
                    "concealed-form"
                } else {
                    "unknown-form"
                },
            ),
            Some(json!({
                "text":"Please complete the additional form.",
                "wants":[{"kind":"form","form":"unknown"}]
            })),
        )
        .await;
        let problem: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status, expected_status, "{problem}");
        assert_eq!(problem["code"], expected_code, "{problem}");
    }

    let row = database
        .query_one(
            "SELECT (SELECT count(*) FROM casework_review_asks WHERE request_id=$1),
                    (SELECT count(*) FROM casework_review_ask_events WHERE request_id=$1)",
            &[&created.request_id],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 0);
    assert_eq!(row.get::<_, i64>(1), 0);
    source_revoked.store(false, Ordering::SeqCst);
    let (status, _, body) = http_json(
        &app,
        "POST",
        with_profile(format!("/v1/review-tasks/{task}/asks"), "staff"),
        &headers(2, "declared-form"),
        Some(json!({"text":"Please complete the additional form.",
            "wants":[{"kind":"form","form":"household-details"}]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let accepted: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        accepted["ask"]["wants"],
        json!([{"kind":"form","form":"household-details"}])
    );
    let (status, _, body) = http_json(
        &app,
        "GET",
        with_profile(format!("/v1/review-tasks/{task}/context"), "staff"),
        &headers(3, "read-form")[..3],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let context: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        context["additionalForms"],
        json!({"household-details":"Household details"})
    );
    idp.stop().await;
}
