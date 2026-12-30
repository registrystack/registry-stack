// SPDX-License-Identifier: Apache-2.0
//! Closing a submission uses only the original producer, policy, source, key
//! and digest, even when the response to creation never arrived.
use super::*;

const CLOSE: &str = "/v1/review-submissions/close";

fn selector(request: &ReviewCreateRequest) -> Value {
    json!({"producer":"registry","source":request.subject.source,"policy":request.policy})
}

fn close(
    token: &str,
    profile: &str,
    key: &str,
    digest: &ContentDigest,
    body: &Value,
) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(with_profile(CLOSE, profile))
        .header("authorization", format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .header("idempotency-key", key)
        .header("registry-review-submission-digest", digest.as_str())
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn receipt(response: axum::response::Response) -> Value {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[REVIEW_PRODUCER_HEADER], "registry");
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("East Hall"));
    serde_json::from_slice(&bytes).unwrap()
}

async fn counts(db: &tokio_postgres::Client) -> [i64; 6] {
    let row = db
        .query_one(
            "SELECT
           (SELECT count(*) FROM casework_review_requests),
           (SELECT count(*) FROM casework_review_tasks WHERE state IN ('open','claimed')),
           (SELECT count(*) FROM casework_idempotency WHERE operation='review.create'),
           (SELECT count(*) FROM casework_review_results),
           (SELECT count(*) FROM casework_review_history WHERE kind='review-cancelled'),
           (SELECT count(*) FROM casework_review_submission_reservations)",
            &[],
        )
        .await
        .unwrap();
    std::array::from_fn(|i| row.get(i))
}

#[tokio::test]
async fn closing_first_survives_restart_and_refuses_every_later_create_on_the_key() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (app, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let timed = submission(&idp, "delayed", false, 3600);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let selector = selector(&timed.request);
    let key = "before-create";
    let request = || close(&token(&idp), "producer", key, &digest, &selector);
    let first = receipt(app.oneshot(request()).await.unwrap()).await;
    assert_eq!(first["disposition"], "prevented");
    assert_eq!(first["submissionDigest"], json!(digest));
    assert!(first["keyDigest"]
        .as_str()
        .is_some_and(|s| ContentDigest::parse(s).is_ok()));
    assert!(first.get("result").is_none() && first.get("acceptance").is_none());
    let app = restart_with_project(&idp, service.store(), project);
    let body = serde_json::to_value(&timed).unwrap();
    for (path, body) in [
        (TIMED_REVIEW_REQUESTS_PATH, &body),
        (REVIEW_REQUESTS_PATH, &body["request"]),
    ] {
        assert_eq!(
            post(&app, &idp, path, key, body).await.status(),
            StatusCode::CONFLICT
        );
    }
    assert_eq!(
        receipt(app.clone().oneshot(request()).await.unwrap()).await,
        first
    );
    assert_eq!(counts(&db).await, [0; 6]);
    assert_eq!(
        app.clone()
            .oneshot(close(
                &token(&idp),
                "producer",
                key,
                &ContentDigest::for_bytes(b"other"),
                &selector
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        post(&app, &idp, TIMED_REVIEW_REQUESTS_PATH, "another", &body)
            .await
            .status(),
        StatusCode::CREATED
    );
    // A semantic reservation under another key must not restore this key.
    assert_eq!(
        post(&app, &idp, TIMED_REVIEW_REQUESTS_PATH, key, &body)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(counts(&db).await, [1, 1, 1, 0, 0, 1]);
}

/// The deployment after its operator changed the policy that the submissions
/// of these tests name. The producer keeps its grants.
fn changed_policy(project: &CaseworkProject) -> CaseworkProject {
    let mut changed = project.clone();
    let policy = changed
        .review_policies
        .iter_mut()
        .find(|policy| policy.id == "street_event")
        .unwrap();
    policy.version = "changed".into();
    assert_ne!(
        changed.compile_policy("street_event").unwrap().binding(),
        project.compile_policy("street_event").unwrap().binding()
    );
    changed
}

async fn problem_code(response: axum::response::Response) -> (StatusCode, String) {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
    let problem: Value = serde_json::from_slice(&bytes).unwrap();
    (status, problem["code"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn a_changed_policy_still_closes_an_unseen_key_and_refuses_the_late_create() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (before, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let after = restart_with_project(&idp, service.store(), changed_policy(&project));
    let timed = submission(&idp, "delayed", false, 3600);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let selector = selector(&timed.request);
    let key = "never-arrived";
    let request = || close(&token(&idp), "producer", key, &digest, &selector);
    let first = receipt(after.clone().oneshot(request()).await.unwrap()).await;
    assert_eq!(first["disposition"], "prevented");
    assert_eq!(first["submissionDigest"], json!(digest));
    assert_eq!(
        receipt(after.clone().oneshot(request()).await.unwrap()).await,
        first
    );
    // The closed key refuses the first request that arrives late, also where
    // the policy it names is still the active one.
    for app in [&after, &before] {
        let late = post(app, &idp, TIMED_REVIEW_REQUESTS_PATH, key, &json!(timed)).await;
        assert_eq!(
            problem_code(late).await,
            (StatusCode::CONFLICT, "idempotency.key-reused".into())
        );
    }
    assert_eq!(counts(&db).await, [0; 6]);
}

#[tokio::test]
async fn a_changed_policy_still_closes_work_that_was_accepted_under_the_original() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (before, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let timed = submission(&idp, "accepted", false, 3600);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let key = "accepted";
    assert_eq!(
        post(
            &before,
            &idp,
            TIMED_REVIEW_REQUESTS_PATH,
            key,
            &json!(timed)
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    let changed = changed_policy(&project);
    let active = changed.compile_policy("street_event").unwrap().binding();
    let after = restart_with_project(&idp, service.store(), changed);
    // The key keeps its own policy. The active one names other work.
    let mut other = selector(&timed.request);
    other["policy"] = json!(active);
    let mismatched = close(&token(&idp), "producer", key, &digest, &other);
    assert_eq!(
        problem_code(after.clone().oneshot(mismatched).await.unwrap()).await,
        (StatusCode::CONFLICT, "review.submission-conflict".into())
    );
    assert_eq!(counts(&db).await, [1, 1, 1, 0, 0, 1]);
    let request = close(
        &token(&idp),
        "producer",
        key,
        &digest,
        &selector(&timed.request),
    );
    let closed = receipt(after.oneshot(request).await.unwrap()).await;
    assert_eq!(closed["disposition"], "cancelled");
    assert_eq!(closed["result"]["submissionDigest"], json!(digest));
    assert_eq!(counts(&db).await, [1, 0, 1, 1, 1, 1]);
}

#[tokio::test]
async fn an_unseen_key_stays_open_while_the_producer_lacks_a_grant() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (granted, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let timed = submission(&idp, "ungranted", false, 3600);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let selector = selector(&timed.request);
    let request = || close(&token(&idp), "producer", "ungranted", &digest, &selector);
    let mut without_policy = project.clone();
    without_policy.trusted_producers[0].review_policies = vec!["fire_safety".into()];
    let mut without_source = project;
    without_source.trusted_producers[0].source_namespaces = vec!["other".into()];
    for (grant, project) in [("policy", without_policy), ("source", without_source)] {
        let app = restart_with_project(&idp, service.store(), project);
        assert_eq!(
            problem_code(app.oneshot(request()).await.unwrap()).await,
            (StatusCode::FORBIDDEN, "operation.not-authorized".into()),
            "{grant}"
        );
    }
    // The refusals blocked nothing. With the grants back, the same close works.
    assert_eq!(
        db.query_one(
            "SELECT count(*) FROM casework_review_submission_closures",
            &[]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        0
    );
    let closed = receipt(granted.oneshot(request()).await.unwrap()).await;
    assert_eq!(closed["disposition"], "prevented");
}

#[tokio::test]
async fn a_changed_policy_never_lets_another_caller_close_the_key() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (before, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let changed = changed_policy(&project);
    let after = restart_with_project(&idp, service.store(), changed.clone());
    let timed = submission(&idp, "contested", false, 3600);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let body = selector(&timed.request);
    let key = "contested";
    let alternate = |selector: &Value| {
        close(
            &alternate_producer_token(&idp),
            "producer-alternate",
            key,
            &digest,
            selector,
        )
    };
    // Another producer can neither name this producer nor reach its key by
    // closing the same text under its own name.
    assert_eq!(
        problem_code(after.clone().oneshot(alternate(&body)).await.unwrap()).await,
        (StatusCode::FORBIDDEN, "operation.not-authorized".into())
    );
    let mut own = body.clone();
    own["producer"] = json!("registry-alternate");
    let response = after.clone().oneshot(alternate(&own)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[REVIEW_PRODUCER_HEADER],
        "registry-alternate"
    );
    assert_eq!(
        post(
            &before,
            &idp,
            TIMED_REVIEW_REQUESTS_PATH,
            key,
            &json!(timed)
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    // The same producer ID under another service identity is another caller.
    let mut renamed = changed;
    renamed.trusted_producers[0].subject = "renamed-service".into();
    let renamed = restart_with_project(&idp, service.store(), renamed);
    let renamed_token = idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_principal": "renamed-service",
        "scope": "casework:producer",
        "registry_actor_kind": "service"
    }));
    assert_eq!(
        problem_code(
            renamed
                .oneshot(close(&renamed_token, "producer", key, &digest, &body))
                .await
                .unwrap()
        )
        .await,
        (StatusCode::NOT_FOUND, "request.not-found".into())
    );
    assert_eq!(counts(&db).await, [1, 1, 1, 0, 0, 1]);
    let closed = after
        .oneshot(close(&token(&idp), "producer", key, &digest, &body))
        .await
        .unwrap();
    assert_eq!(receipt(closed).await["disposition"], "cancelled");
}

#[tokio::test]
async fn closing_a_lost_create_acknowledgement_settles_once_and_keeps_the_receipt() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (app, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let timed = submission(&idp, "in-flight", false, 3600);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let body = serde_json::to_value(&timed).unwrap();
    let key = "lost-admission";
    let response = post(&app, &idp, TIMED_REVIEW_REQUESTS_PATH, key, &body).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    drop(response);
    let request = || {
        close(
            &token(&idp),
            "producer",
            key,
            &digest,
            &selector(&timed.request),
        )
    };
    let first = receipt(app.oneshot(request()).await.unwrap()).await;
    assert_eq!(first["disposition"], "cancelled");
    assert_eq!(first["result"]["status"], "cancelled");
    assert_eq!(first["result"]["submissionDigest"], json!(digest));
    let app = restart_with_project(&idp, service.store(), project);
    assert_eq!(
        receipt(app.clone().oneshot(request()).await.unwrap()).await,
        first
    );
    let recovered = post(&app, &idp, TIMED_REVIEW_REQUESTS_PATH, key, &body).await;
    assert_eq!(recovered.status(), StatusCode::OK);
    let recovered: TimedReviewRequestAccepted =
        serde_json::from_slice(&to_bytes(recovered.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(first["acceptance"]["accepted"], json!(recovered.accepted));
    assert_eq!(
        first["result"]["requestId"],
        json!(recovered.accepted.request_id)
    );
    assert_eq!(counts(&db).await, [1, 0, 1, 1, 1, 1]);
}

#[tokio::test]
async fn closing_refuses_wrong_authority_policy_digest_and_ambiguous_headers_without_changes() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (app, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let original = submission(&idp, "sensitive", false, 3600).request;
    let digest = submission_digest("registry", "events", &original).unwrap();
    let key = "exact-key";
    let body = selector(&original);
    let valid = || close(&token(&idp), "producer", key, &digest, &body);
    let unauthorized = || {
        close(
            &alternate_producer_token(&idp),
            "producer-alternate",
            key,
            &digest,
            &body,
        )
    };
    for req in [
        unauthorized(),
        close(&reviewer_token(&idp), "staff", key, &digest, &body),
    ] {
        assert!(app
            .clone()
            .oneshot(req)
            .await
            .unwrap()
            .status()
            .is_client_error());
    }
    assert_eq!(
        post(&app, &idp, REVIEW_REQUESTS_PATH, key, &json!(original))
            .await
            .status(),
        StatusCode::CREATED
    );
    for req in [
        unauthorized(),
        close(&reviewer_token(&idp), "staff", key, &digest, &body),
    ] {
        assert!(app
            .clone()
            .oneshot(req)
            .await
            .unwrap()
            .status()
            .is_client_error());
    }
    for (field, changed) in [
        ("producer", json!("someone-else")),
        ("source", json!("not-admitted")),
        (
            "policy",
            json!(project.compile_policy("fire_safety").unwrap().binding()),
        ),
        ("context", json!(original.context)),
    ] {
        let mut bad = body.clone();
        bad[field] = changed;
        let req = close(&token(&idp), "producer", key, &digest, &bad);
        assert!(
            app.clone()
                .oneshot(req)
                .await
                .unwrap()
                .status()
                .is_client_error(),
            "{field}"
        );
    }
    for name in ["idempotency-key", "registry-review-submission-digest"] {
        let mut duplicate = valid();
        let value = duplicate.headers()[name].clone();
        duplicate.headers_mut().append(name, value);
        let mut absent = valid();
        absent.headers_mut().remove(name);
        for req in [duplicate, absent] {
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::BAD_REQUEST
            );
        }
    }
    assert_eq!(
        app.clone()
            .oneshot(close(
                &token(&idp),
                "producer",
                key,
                &ContentDigest::for_bytes(b"other"),
                &body
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    let mut revoked = project;
    revoked.trusted_producers[0].review_policies = vec!["fire_safety".into()];
    let other = restart_with_project(&idp, service.store(), revoked);
    assert!(other
        .clone()
        .oneshot(valid())
        .await
        .unwrap()
        .status()
        .is_client_error());
    assert_eq!(counts(&db).await, [1, 1, 1, 0, 0, 1]);
    let first = receipt(app.clone().oneshot(valid()).await.unwrap()).await;
    assert_eq!(first["disposition"], "cancelled");
    assert!(other
        .oneshot(valid())
        .await
        .unwrap()
        .status()
        .is_client_error());
    assert_eq!(counts(&db).await, [1, 0, 1, 1, 1, 1]);
}

// Block the first transaction just before insertion and observe the second
// waiting behind it on the advisory lock. No sleep picks the winner.
async fn wait_for_lock(db: &tokio_postgres::Client, query: &str, table: &str) {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while !db
            .query_one(query, &[&table])
            .await
            .unwrap()
            .get::<_, bool>(0)
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first writer and its caller must serialize");
}

#[tokio::test]
async fn locked_create_and_close_serialize_in_both_commit_orders() {
    let idp = MockIdp::start().await;
    for close_first in [true, false] {
        let (app, _, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
        let original = submission(&idp, "race", false, 3600).request;
        let digest = submission_digest("registry", "events", &original).unwrap();
        let key = "race";
        let close = close(&token(&idp), "producer", key, &digest, &selector(&original));
        let create = Request::builder()
            .method("POST")
            .uri(with_profile(REVIEW_REQUESTS_PATH, "producer"))
            .header("authorization", format!("Bearer {}", token(&idp)))
            .header(CONTENT_TYPE, "application/json")
            .header("idempotency-key", key)
            .body(Body::from(json!(original).to_string()))
            .unwrap();
        let (table, first, second) = if close_first {
            ("casework_review_submission_closures", close, create)
        } else {
            ("casework_review_requests", create, close)
        };
        db.batch_execute(&format!("BEGIN; LOCK TABLE {table} IN SHARE MODE"))
            .await
            .unwrap();
        let first = tokio::spawn(app.clone().oneshot(first));
        wait_for_lock(
            &db,
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation=to_regclass($1) AND NOT granted)",
            table,
        )
        .await;
        let second = tokio::spawn(app.oneshot(second));
        wait_for_lock(
            &db,
            "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_locks waiting
               ON l.pid=ANY(pg_blocking_pids(waiting.pid))
             WHERE l.relation=to_regclass($1) AND NOT l.granted
               AND waiting.locktype='advisory' AND NOT waiting.granted)",
            table,
        )
        .await;
        db.batch_execute("COMMIT").await.unwrap();
        let first = first.await.unwrap().unwrap();
        let second = second.await.unwrap().unwrap();
        if close_first {
            assert_eq!(receipt(first).await["disposition"], "prevented");
            assert_eq!(second.status(), StatusCode::CONFLICT);
            assert_eq!(counts(&db).await, [0; 6]);
        } else {
            assert_eq!(first.status(), StatusCode::CREATED);
            assert_eq!(receipt(second).await["disposition"], "cancelled");
            assert_eq!(counts(&db).await, [1, 0, 1, 1, 1, 1]);
        }
    }
}

#[tokio::test]
async fn closing_after_an_officer_decides_returns_the_exact_retained_winner() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
    let timed = submission(&idp, "signed", false, 3600);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let (client, server) = native_review_client(app.clone()).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let accepted = admit(&client, &producer, &timed).await;
    let reviewer = human_token(&idp, "reviewer", "staff");
    let held = claim(&client, &reviewer, &accepted).await;
    client
        .decide_review_task(
            CaseworkAuth::new(&reviewer, "staff"),
            held.task_id,
            held.revision,
            "vote",
            &approve(),
        )
        .await
        .unwrap();
    let winner = available(client.timed_review_result(auth(), &accepted).await.unwrap());
    let close = || {
        close(
            &token(&idp),
            "producer",
            "signed",
            &digest,
            &selector(&timed.request),
        )
    };
    let before = counts(&db).await;
    let (a, b) = tokio::join!(app.clone().oneshot(close()), app.oneshot(close()));
    let first = receipt(a.unwrap()).await;
    assert_eq!(first, receipt(b.unwrap()).await);
    assert_eq!(first["disposition"], "already-terminal");
    assert_eq!(first["result"], json!(winner));
    assert_eq!(counts(&db).await, before);
    assert_eq!(before, [1, 0, 1, 1, 0, 1]);
    server.abort();
}

#[tokio::test]
async fn closing_uses_owner_time_and_recovers_lost_audit_and_commit_acknowledgements() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (app, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let timed = submission(&idp, "sensitive-reference", false, 1);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let req = |key| {
        close(
            &token(&idp),
            "producer",
            key,
            &digest,
            &selector(&timed.request),
        )
    };
    let (audit, capture) = CaseworkAudit::capture();
    let restarted = restart_with_project(
        &idp,
        &service.store().clone().with_audit(audit),
        project.clone(),
    );
    capture.lose_next_commit_acknowledgment();
    let first = receipt(restarted.oneshot(req("lost-commit")).await.unwrap()).await;
    assert_eq!(first["disposition"], "prevented");
    assert_eq!(
        first,
        receipt(app.clone().oneshot(req("lost-commit")).await.unwrap()).await
    );
    let log = serde_json::to_string(&capture.entries()).unwrap();
    assert!(
        !log.contains("lost-commit")
            && !log.contains(digest.as_str())
            && !log.contains("sensitive-reference")
    );
    let key = "expired";
    let created = post(&app, &idp, TIMED_REVIEW_REQUESTS_PATH, key, &json!(timed)).await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let accepted: TimedReviewRequestAccepted =
        serde_json::from_slice(&to_bytes(created.into_body(), 8192).await.unwrap()).unwrap();
    let (audit, capture) = CaseworkAudit::capture();
    let stopped = restart_with_project(
        &idp,
        &service.store().clone().with_audit(audit),
        project.clone(),
    );
    capture.refuse_after(0);
    assert_eq!(
        stopped.oneshot(req(key)).await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(counts(&db).await, [1, 1, 1, 0, 0, 1]);
    wait_until(&db, accepted.due_at).await;
    let (audit, capture) = CaseworkAudit::capture();
    let failed_reply =
        restart_with_project(&idp, &service.store().clone().with_audit(audit), project);
    capture.refuse_after(1);
    let unavailable = failed_reply.oneshot(req(key)).await.unwrap();
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        !String::from_utf8_lossy(&to_bytes(unavailable.into_body(), 8192).await.unwrap())
            .contains(digest.as_str())
    );
    assert_eq!(counts(&db).await, [1, 0, 1, 1, 0, 1]);
    let recovered = receipt(app.clone().oneshot(req(key)).await.unwrap()).await;
    assert_eq!(recovered["disposition"], "already-terminal");
    assert_eq!(recovered["result"]["status"], "expired");
    assert_eq!(
        recovered["result"]["requestId"],
        json!(accepted.accepted.request_id)
    );
    let first = serde_json::to_string(&recovered).unwrap();
    assert_eq!(
        first,
        serde_json::to_string(&receipt(app.clone().oneshot(req(key)).await.unwrap()).await)
            .unwrap()
    );
    assert_eq!(counts(&db).await, [1, 0, 1, 1, 0, 1]);
}

#[tokio::test]
async fn closure_and_signature_share_the_request_lock_and_keep_one_winner() {
    const TABLE: &str = "casework_review_results";
    const FIRST: &str =
        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation=to_regclass($1) AND NOT granted)";
    let idp = MockIdp::start().await;
    for close_first in [true, false] {
        let (app, _, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
        let (client, server) = native_review_client(app).await;
        let producer = BearerToken::new(token(&idp)).unwrap();
        let auth = || CaseworkAuth::new(&producer, "producer");
        let timed = submission(&idp, "contested", false, 3600);
        let digest = timed_submission_digest("registry", "events", &timed).unwrap();
        let accepted = admit(&client, &producer, &timed).await;
        let staff = human_token(&idp, "reviewer", "staff");
        let held = claim(&client, &staff, &accepted).await;
        db.batch_execute("BEGIN; LOCK TABLE casework_review_results IN SHARE MODE")
            .await
            .unwrap();
        let vote = async {
            if close_first {
                wait_for_lock(&db, FIRST, TABLE).await;
            }
            client
                .decide_review_task(
                    CaseworkAuth::new(&staff, "staff"),
                    held.task_id,
                    held.revision,
                    "signature",
                    &approve(),
                )
                .await
        };
        let stop = async {
            if !close_first {
                wait_for_lock(&db, FIRST, TABLE).await;
            }
            client
                .close_timed_review_submission(auth(), "registry", "contested", &timed, &digest)
                .await
        };
        let release = async {
            wait_for_lock(&db,
                "SELECT EXISTS(SELECT 1 FROM pg_locks l JOIN pg_locks w ON l.pid=ANY(pg_blocking_pids(w.pid))
                 WHERE l.relation=to_regclass($1) AND NOT l.granted AND NOT w.granted)",TABLE
            ).await;
            db.batch_execute("COMMIT").await.unwrap();
        };
        let (vote, stop, ()) = tokio::join!(vote, stop, release);
        let stop = stop.unwrap().value;
        let settled = available(client.timed_review_result(auth(), &accepted).await.unwrap());
        let evidence = match stop {
            ReviewSubmissionClosure::Cancelled { result, .. } if close_first => {
                assert!(matches!(
                    vote,
                    Err(CaseworkClientError::Problem {
                        status: 404 | 409 | 412,
                        ..
                    })
                ));
                assert_eq!(settled.status, ReviewResultStatus::Cancelled);
                result
            }
            ReviewSubmissionClosure::AlreadyTerminal { result, .. } if !close_first => {
                vote.unwrap();
                assert_eq!(settled.status, ReviewResultStatus::Approved);
                result
            }
            _ => panic!("only the first writer can settle"),
        };
        assert_eq!(*evidence, settled);
        assert_eq!(counts(&db).await, [1, 0, 1, 1, i64::from(close_first), 1]);
        server.abort();
    }
}
