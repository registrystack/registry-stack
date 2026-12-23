// SPDX-License-Identifier: Apache-2.0
//! The `work` member on the wire: what Casework accepts, what counts as a
//! repeat, and that nobody reads it back.
use super::*;

const PROCEDURE: &str = "small-event-permit";
const STEP: &str = "check-place";

/// A question to the one-stage answer policy, without `work`.
fn question(issuer: &str) -> Value {
    let mut request = review_request_for_subject("event-7", "ref-event-7", issuer);
    request.title = Some("Is the place free on that day?".to_owned());
    request.policy = PolicySelection::current("registry-answer");
    request.context = ReviewContext::Submitted {
        snapshot: json!({}),
    };
    serde_json::to_value(request).unwrap()
}

async fn post(
    app: &axum::Router,
    token: &str,
    key: &str,
    body: &Value,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile("/v1/review-requests", "producer"))
                .header("authorization", format!("Bearer {token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", key)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn text(response: axum::response::Response) -> String {
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn a_missing_round_is_the_first_and_no_response_repeats_the_work() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _) = app(&idp).await;
    let producer = token(&idp);
    let mut body = question(&idp.issuer());
    body["work"] = json!({"procedure": PROCEDURE, "step": STEP});
    let created = post(&app, &producer, "ask-1", &body).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created = text(created).await;
    body["work"]["round"] = json!(1);
    let repeated = post(&app, &producer, "ask-2", &body).await;
    assert_eq!(repeated.status(), StatusCode::OK);
    let repeated = text(repeated).await;
    let accepted: ReviewRequestAccepted = serde_json::from_str(&created).unwrap();
    assert_eq!(
        serde_json::from_str::<ReviewRequestAccepted>(&repeated).unwrap(),
        accepted
    );

    let reviewer = reviewer_token(&idp);
    let read = |path: String, profile: &'static str, bearer: String| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::builder()
                        .uri(with_profile(&path, profile))
                        .header("authorization", format!("Bearer {bearer}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            text(response).await
        }
    };
    let list = read("/v1/review-tasks".to_owned(), "staff", reviewer.clone()).await;
    let page: ReviewTaskPage = serde_json::from_str(&list).unwrap();
    assert_eq!(page.items.len(), 1);
    let task = format!("/v1/review-tasks/{}", page.items[0].task_id);
    let request = format!("/v1/review-requests/{}", accepted.request_id);
    let mut read_back = vec![created, repeated, list];
    read_back.push(read(task.clone(), "staff", reviewer.clone()).await);
    read_back.push(read(format!("{task}/context"), "staff", reviewer).await);
    read_back.push(read(request, "producer", producer).await);
    for answer in read_back {
        assert!(!answer.contains(PROCEDURE), "{answer}");
        assert!(!answer.contains(STEP), "{answer}");
    }
}

#[tokio::test]
async fn work_that_is_not_a_bounded_identifier_is_refused_and_stores_nothing() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_database(&idp).await;
    let producer = token(&idp);
    let shape = StatusCode::UNPROCESSABLE_ENTITY;
    let value = StatusCode::BAD_REQUEST;
    for (work, status, code) in [
        (json!(null), shape, "request.unprocessable"),
        (
            json!({"procedure": PROCEDURE}),
            shape,
            "request.unprocessable",
        ),
        (
            json!({"procedure": PROCEDURE, "step": STEP, "label": "Small event"}),
            shape,
            "request.unprocessable",
        ),
        (
            json!({"procedure": PROCEDURE, "step": STEP, "round": 0}),
            value,
            "request.invalid",
        ),
        (
            json!({"procedure": PROCEDURE, "step": "check\u{1f}place"}),
            value,
            "request.invalid",
        ),
        (
            json!({"procedure": "", "step": STEP}),
            value,
            "request.invalid",
        ),
        (
            json!({"procedure": "x".repeat(129), "step": STEP}),
            value,
            "request.invalid",
        ),
    ] {
        let mut body = question(&idp.issuer());
        body["work"] = work.clone();
        let response = post(&app, &producer, "refused", &body).await;
        assert_eq!(response.status(), status, "{work}");
        let problem: Value = serde_json::from_str(&text(response).await).unwrap();
        assert_eq!(problem["code"], code, "{work}");
        assert!(!problem.to_string().contains(PROCEDURE), "{problem}");
    }
    let stored: i64 = database
        .query_one("SELECT count(*) FROM casework_review_requests", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(stored, 0);
}
