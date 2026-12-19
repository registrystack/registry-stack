// SPDX-License-Identifier: Apache-2.0
use super::*;

const REQUESTS: &str = "/v1/operator/review-requests";
const DELIVERIES: &str = "/v1/operator/completion-deliveries";

async fn redeliver(
    app: &axum::Router,
    auth: &str,
    event: Uuid,
    generation: i64,
    key: &str,
    reason: &str,
) -> StatusCode {
    let (status, headers, body) = http_json(
        app,
        "POST",
        format!("{DELIVERIES}/{event}/redeliver"),
        &[
            ("authorization", format!("Bearer {auth}")),
            ("if-match", format!("\"{generation}\"")),
            ("idempotency-key", key.into()),
        ],
        Some(json!({"reasonCode":reason})),
    )
    .await;
    assert_eq!(headers["cache-control"], "no-store");
    if status.is_success() {
        assert!(body.is_empty());
    }
    assert!(!String::from_utf8_lossy(&body).contains("canary"));
    status
}

#[tokio::test]
async fn redelivery_is_disabled_without_a_recovery_profile() {
    let idp = MockIdp::start().await;
    let (app, ..) = app_with_project(&idp, operator_project(&idp)).await;
    let token = credential(&idp, "casework:monitor casework:recover", "human");
    assert_eq!(
        redeliver(&app, &token, Uuid::new_v4(), 1, "closed", "incident").await,
        StatusCode::FORBIDDEN
    );
    idp.stop().await;
}

fn operator_project(idp: &MockIdp) -> CaseworkProject {
    let mut project = project(&idp.issuer());
    project
        .access_profiles
        .push(profile("monitor", CaseworkActsAs::Operator));
    project.trusted_producers[0].completion = Some(ReviewCompletionDestinationPolicy {
        destination_id: "destination-canary".into(),
        recipient_binding: "recipient-canary".into(),
    });
    project
}

fn credential(idp: &MockIdp, scope: &str, kind: &str) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "operator-canary",
        "registry_principal": "operator-canary",
        "scope": scope,
        "registry_actor_kind": kind
    }))
}

async fn get(app: &axum::Router, auth: &str, uri: &str, expected: StatusCode) -> Value {
    let (status, headers, body) = http_json(
        app,
        "GET",
        uri.into(),
        &[("authorization", format!("Bearer {auth}"))],
        None,
    )
    .await;
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, expected, "{uri} {body}");
    assert_eq!(headers["cache-control"], "no-store");
    assert!(!body.to_string().contains("canary"));
    body
}

#[tokio::test]
async fn operator_reads_require_a_direct_operator_and_grant_no_other_access() {
    let idp = MockIdp::start().await;
    let (app, ..) = app_with_project(&idp, operator_project(&idp)).await;
    let operator = credential(&idp, "casework:monitor", "human");
    let service = credential(&idp, "casework:monitor", "service");
    let delegated = delegated_staff_read_token_value_with_scopes(
        &idp,
        "reviewer",
        "casework:monitor casework:staff:delegated-read",
    );
    let staff = reviewer_token(&idp);
    let supervisor = credential(&idp, "casework:supervisor", "human");
    let admin = credential(&idp, "casework:administrator", "human");
    let producer = token(&idp);
    let id = Uuid::new_v4();
    for collection in [REQUESTS, DELIVERIES] {
        for path in [collection.to_owned(), format!("{collection}/{id}")] {
            let (status, _, _) = http_json(&app, "GET", path.clone(), &[], None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            get(
                &app,
                &delegated,
                &with_profile(&path, "monitor"),
                StatusCode::UNAUTHORIZED,
            )
            .await;
            for (cred, selected) in [
                (&service, "monitor"),
                (&admin, "administrator"),
                (&staff, "staff"),
                (&supervisor, "supervisor"),
                (&producer, "producer"),
            ] {
                get(
                    &app,
                    cred,
                    &with_profile(&path, selected),
                    StatusCode::FORBIDDEN,
                )
                .await;
            }
            get(
                &app,
                &operator,
                &with_profile(&path, "staff"),
                StatusCode::FORBIDDEN,
            )
            .await;
            let (status, _, _) = http_json(
                &app,
                "GET",
                path.clone(),
                &[
                    ("authorization", format!("Bearer {operator}")),
                    (SOURCE_PROFILE_HEADER, "reviewer-source".into()),
                ],
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, _, _) = http_json(
                &app,
                "GET",
                path.clone(),
                &[
                    ("authorization", format!("Bearer {operator}")),
                    (SOURCE_PROFILE_HEADER, "reviewer-source".into()),
                    (
                        SOURCE_AUTHORIZATION_HEADER,
                        format!("Bearer {}", source_token_value(&idp)),
                    ),
                ],
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, _, _) = http_json(
                &app,
                "POST",
                path,
                &[("authorization", format!("Bearer {operator}"))],
                None,
            )
            .await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        }
        for query in [
            "limit=0",
            "limit=101",
            "limit=1&limit=2",
            "cursor=bad",
            "state=approved",
            "minAgeSeconds=-1",
            "minAgeSeconds=4294967296",
            "subject=canary",
        ] {
            get(
                &app,
                &operator,
                &format!("{collection}?{query}"),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        get(
            &app,
            &operator,
            &format!("{collection}/{id}?limit=1"),
            StatusCode::BAD_REQUEST,
        )
        .await;
        get(
            &app,
            &operator,
            &format!("{collection}/{id}"),
            StatusCode::NOT_FOUND,
        )
        .await;
    }
    for path in [
        "/v1/casework",
        "/v1/review-policies",
        "/v1/directory",
        "/v1/review-tasks",
        "/v1/review-results",
        &format!("/v1/review-requests/{id}"),
        &format!("/v1/review-tasks/{id}/context"),
    ] {
        get(
            &app,
            &operator,
            &with_profile(path, "monitor"),
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    let (status, _, _) = http_json(
        &app,
        "POST",
        with_profile(format!("/v1/review-tasks/{id}/claim"), "monitor"),
        &[
            ("authorization", format!("Bearer {operator}")),
            ("if-match", "\"1\"".into()),
            ("idempotency-key", "operator-claim".into()),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let combined = credential(&idp, "casework:monitor casework:staff", "human");
    get(
        &app,
        &combined,
        &with_profile(REQUESTS, "staff"),
        StatusCode::FORBIDDEN,
    )
    .await;
    get(
        &app,
        &combined,
        &with_profile("/v1/casework", "monitor"),
        StatusCode::FORBIDDEN,
    )
    .await;
    let (status, _, _) = http_json(
        &app,
        "GET",
        "/v1/casework".into(),
        &[("authorization", format!("Bearer {combined}"))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    get(&app, &combined, REQUESTS, StatusCode::OK).await;
    idp.stop().await;
}

#[tokio::test]
async fn operator_reads_withhold_metadata_when_audit_fails() {
    let idp = MockIdp::start().await;
    let operator = credential(&idp, "casework:monitor", "human");
    for accepted in [0, 1] {
        let (audit, capture) = CaseworkAudit::capture();
        let (app, _, _, _, _, _, db) =
            app_with_project_options(&idp, operator_project(&idp), None, false, Some(audit), None)
                .await;
        let (request, _) = create_answer_task(&app, &db, &idp, "audit-canary").await;
        let n = capture.entries().len();
        capture.refuse_after(n + accepted);
        let body = get(&app, &operator, REQUESTS, StatusCode::SERVICE_UNAVAILABLE).await;
        assert!(!body.to_string().contains(&request.request_id.to_string()));
        assert_eq!(capture.entries().len(), n + accepted);
    }
    idp.stop().await;
}

async fn complete(
    app: &axum::Router,
    db: &tokio_postgres::Client,
    idp: &MockIdp,
    reference: &str,
) -> (Uuid, Uuid) {
    let (accepted, task) = create_answer_task(app, db, idp, reference).await;
    let staff = reviewer_token(idp);
    claim_task_over_http(app, task, &staff, &format!("claim-{reference}")).await;
    let decision = serde_json::to_value(answer_decision()).unwrap();
    let response =
        decide_task_over_http(app, task, &staff, &format!("decide-{reference}"), &decision).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let event = db
        .query_one(
            "SELECT event_id FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&accepted.request_id],
        )
        .await
        .unwrap()
        .get(0);
    (accepted.request_id, event)
}

#[tokio::test]
async fn operator_pages_filter_retained_metadata_and_never_release_payloads() {
    let idp = MockIdp::start().await;
    let (audit, capture) = CaseworkAudit::capture();
    let (app, _, revoked, _, _, _, db) =
        app_with_project_options(&idp, operator_project(&idp), None, false, Some(audit), None)
            .await;
    let operator = credential(&idp, "casework:monitor", "human");
    let (open, _) = create_task(
        &app,
        &db,
        &idp,
        &review_request("source-canary", &idp.issuer()),
    )
    .await;
    revoked.store(true, Ordering::SeqCst);
    let first = complete(&app, &db, &idp, "first-canary").await;
    let second = complete(&app, &db, &idp, "second-canary").await;
    // The later UUID matches both filters. A scan limited before filtering would miss it.
    let ((other_request, other_event), (request, event)) = if first.1 < second.1 {
        (first, second)
    } else {
        (second, first)
    };
    db.execute("UPDATE casework_review_completion_outbox SET attempt=2,last_failure_class='private-canary' WHERE event_id=$1", &[&event]).await.unwrap();
    db.execute("UPDATE casework_review_terminal_events SET completed_at=now()-interval '2 hours' WHERE event_id=$1", &[&event]).await.unwrap();
    db.execute("UPDATE casework_review_requests SET created_at=now()-interval '2 hours' WHERE request_id=$1", &[&request]).await.unwrap();

    let start = capture.entries().len();
    let ok = StatusCode::OK;
    let closed = get(
        &app,
        &operator,
        &with_profile(format!("{REQUESTS}/{request}"), "monitor"),
        ok,
    )
    .await;
    assert!(closed["createdAt"].is_string());
    assert_eq!(
        closed,
        json!({"requestId":request,"state":"closed","createdAt":closed["createdAt"]})
    );
    let filtered = get(
        &app,
        &operator,
        &format!("{REQUESTS}?state=closed&minAgeSeconds=3600&limit=1"),
        ok,
    )
    .await;
    assert_eq!(filtered, json!({"items":[closed]}));
    let active = get(&app, &operator, &format!("{REQUESTS}?state=reviewing"), ok).await;
    assert_eq!(
        active,
        json!({"items":[{"requestId":open.request_id,"state":"reviewing","createdAt":active["items"][0]["createdAt"]}]})
    );
    let first_page = get(
        &app,
        &operator,
        &format!("{REQUESTS}?state=closed&limit=1"),
        ok,
    )
    .await;
    let lower = request.min(other_request);
    assert_eq!(first_page["nextCursor"], json!(lower));
    assert_eq!(first_page["items"][0]["requestId"], json!(lower));
    let second_page = get(
        &app,
        &operator,
        &format!("{REQUESTS}?state=closed&limit=1&cursor={lower}"),
        ok,
    )
    .await;
    assert_eq!(
        second_page["items"][0]["requestId"],
        json!(request.max(other_request))
    );
    assert!(second_page.get("nextCursor").is_none());

    let retry = get(&app, &operator, &format!("{DELIVERIES}/{event}"), ok).await;
    assert!(retry["completedAt"].is_string() && retry["updatedAt"].is_string());
    assert_eq!(
        retry,
        json!({"eventId":event,"requestId":request,"state":"retrying","attempts":2,
        "lastFailureClass":"other","completedAt":retry["completedAt"],"updatedAt":retry["updatedAt"]})
    );
    for query in [
        "state=retrying".to_owned(),
        "minAgeSeconds=3600".to_owned(),
        format!("requestId={request}"),
        format!("cursor={other_event}"),
    ] {
        let page = get(
            &app,
            &operator,
            &format!("{DELIVERIES}?{query}&limit=1"),
            ok,
        )
        .await;
        assert_eq!(page, json!({"items":[retry]}));
    }
    let pending = get(&app, &operator, &format!("{DELIVERIES}/{other_event}"), ok).await;
    assert_eq!(pending["state"], "pending");
    assert_eq!(pending["attempts"], 0);
    assert!(pending.get("lastFailureClass").is_none());
    let page = get(&app, &operator, &format!("{DELIVERIES}?limit=1"), ok).await;
    assert_eq!(page, json!({"items":[pending],"nextCursor":other_event}));
    let page = get(
        &app,
        &operator,
        &format!("{DELIVERIES}?state=pending&requestId={request}"),
        ok,
    )
    .await;
    assert_eq!(page, json!({"items":[]}));

    let logs = capture.entries();
    let reads = &logs[start..];
    assert!(!reads.is_empty());
    for pair in reads.chunks(2) {
        assert_eq!(pair[0]["phase"], "request");
        assert!(pair[0]["record"]["principalPseudonym"].is_string());
        assert_eq!(pair[1]["record"]["outcome"], "succeeded");
    }
    let rendered = serde_json::to_string(reads).unwrap();
    assert!(rendered.contains(&capture.reference("reviewRequestId", &request.to_string())));
    assert!(rendered.contains(&capture.reference("completionEventId", &event.to_string())));
    for value in ["canary", &event.to_string(), &request.to_string()] {
        assert!(!rendered.contains(value));
    }

    // A late retention pass cannot extend visibility.
    db.execute("UPDATE casework_review_requests SET terminal_at=now()-interval '2 hours', result_available_until=now()-interval '1 hour' WHERE request_id=$1", &[&request]).await.unwrap();
    db.execute("UPDATE casework_review_completion_outbox SET state='expired',next_attempt_at=NULL,expired_at=now(),retained_until=now()-interval '1 hour' WHERE event_id=$1",&[&other_event]).await.unwrap();
    for path in [
        format!("{REQUESTS}/{request}"),
        format!("{DELIVERIES}/{event}"),
        format!("{DELIVERIES}/{other_event}"),
    ] {
        get(&app, &operator, &path, StatusCode::NOT_FOUND).await;
    }
    assert_eq!(
        get(&app, &operator, DELIVERIES, ok).await,
        json!({"items":[]})
    );
    let closed = get(&app, &operator, &format!("{REQUESTS}?state=closed"), ok).await;
    assert_eq!(closed["items"].as_array().unwrap().len(), 1);
    assert_eq!(closed["items"][0]["requestId"], json!(other_request));
    idp.stop().await;
}

#[tokio::test]
async fn operator_delivery_filters_match_each_dispatch_state_without_changing_it() {
    let idp = MockIdp::start().await;
    let (app, service, _, _, _, _, db) = app_with_project(&idp, operator_project(&idp)).await;
    let operator = credential(&idp, "casework:monitor", "human");
    let (_, event) = complete(&app, &db, &idp, "dispatch-canary").await;
    let recovery = recovery_router(&idp, service.store(), CaseworkAudit::capture().0);
    let auth = credential(&idp, "casework:recover", "human");
    assert_eq!(
        redeliver(&recovery, &auth, event, 1, "pending", "incident").await,
        StatusCode::PRECONDITION_FAILED
    );
    for state in [
        "leased",
        "unknown",
        "dead-lettered",
        "expired",
        "cancelled",
        "delivered",
    ] {
        db.execute(
            "UPDATE casework_review_completion_outbox
             SET state=$2, attempt=1, next_attempt_at=NULL, last_failure_class='delivery_failed',
                 attempt_started_at=CASE WHEN $2='leased' THEN now() END,
                 lease_expires_at=CASE WHEN $2='leased' THEN now()+interval '1 minute' END,
                 lease_token=CASE WHEN $2='leased' THEN gen_random_uuid() END,
                 dead_lettered_at=CASE WHEN $2='dead-lettered' THEN now() END,
                 expired_at=CASE WHEN $2='expired' THEN now() END,
                 delivered_at=CASE WHEN $2='delivered' THEN now() END
             WHERE event_id=$1",
            &[&event, &state],
        )
        .await
        .unwrap();
        let snapshot = || {
            db.query_one(
                "SELECT to_jsonb(d) FROM casework_review_completion_outbox d",
                &[],
            )
        };
        let before: Value = snapshot().await.unwrap().get(0);
        let path = format!("{DELIVERIES}?state={state}&limit=100");
        let page = get(&app, &operator, &path, StatusCode::OK).await;
        let delivery = &page["items"][0];
        assert_eq!(delivery["state"], state);
        assert_eq!(delivery["eventId"], json!(event));
        assert_eq!(delivery["lastFailureClass"], "delivery_failed");
        if state != "dead-lettered" {
            let detail = get(
                &recovery,
                &auth,
                &format!("{DELIVERIES}/{event}"),
                StatusCode::OK,
            )
            .await;
            assert!(detail.get("redeliveryGeneration").is_none());
            assert_eq!(
                redeliver(&recovery, &auth, event, 1, state, "incident").await,
                StatusCode::PRECONDITION_FAILED
            );
        }
        assert_eq!(before, snapshot().await.unwrap().get::<_, Value>(0));
    }
    idp.stop().await;
}

fn recovery_project(idp: &MockIdp) -> CaseworkProject {
    let mut project = operator_project(idp);
    project
        .access_profiles
        .push(profile("recover", CaseworkActsAs::Recovery));
    project
}

fn recovery_router(idp: &MockIdp, store: &PostgresStore, audit: CaseworkAudit) -> axum::Router {
    let project = recovery_project(idp);
    let service = CaseworkService::new(store.clone().with_audit(audit), project.clone(), [])
        .unwrap()
        .with_completion_destinations(["destination-canary".to_owned()]);
    router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service,
        authenticator: Arc::new(
            CaseworkAuthenticator::new(&project, vec![issuer_verifier("main", idp, false)])
                .unwrap(),
        ),
        project: Arc::new(project),
    })
}

async fn dead_letter(store: &PostgresStore) -> ReviewCompletion {
    let lease =
        registry_casework::claim_review_completion_for_test(store.clone(), "destination-canary", 1)
            .await
            .unwrap()
            .unwrap();
    registry_casework::finish_review_completion_for_test(
        store.clone(),
        "destination-canary",
        1,
        &lease,
        false,
    )
    .await
    .unwrap();
    lease.event().clone()
}

#[tokio::test]
async fn redelivery_requires_direct_recovery_without_other_authority() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, db) = app_with_project(&idp, recovery_project(&idp)).await;
    let (_, event) = complete(&app, &db, &idp, "roles-canary").await;
    let auth = credential(&idp, "casework:recover", "human");
    let path = format!("{DELIVERIES}/{event}/redeliver");
    for (token, selected, expected) in [
        (
            credential(&idp, "casework:monitor casework:recover", "human"),
            "monitor",
            StatusCode::FORBIDDEN,
        ),
        (
            credential(&idp, "casework:administrator", "human"),
            "administrator",
            StatusCode::FORBIDDEN,
        ),
        (
            credential(&idp, "casework:supervisor", "human"),
            "supervisor",
            StatusCode::FORBIDDEN,
        ),
        (reviewer_token(&idp), "staff", StatusCode::FORBIDDEN),
        (token(&idp), "producer", StatusCode::FORBIDDEN),
        (
            credential(&idp, "casework:recover", "service"),
            "recover",
            StatusCode::FORBIDDEN,
        ),
        (
            delegated_staff_read_token_value_with_scopes(
                &idp,
                "reviewer",
                "casework:recover casework:staff:delegated-read",
            ),
            "recover",
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let (status, _, _) = http_json(
            &app,
            "POST",
            with_profile(&path, selected),
            &[
                ("authorization", format!("Bearer {token}")),
                ("if-match", "\"1\"".into()),
                ("idempotency-key", "attempt".into()),
            ],
            Some(json!({"reasonCode":"receiver-recovered"})),
        )
        .await;
        assert_eq!(status, expected, "{selected}");
    }
    for read in [REQUESTS, DELIVERIES] {
        get(&app, &auth, read, StatusCode::OK).await;
    }
    for read in [
        "/v1/casework",
        "/v1/review-policies",
        "/v1/directory",
        "/v1/review-tasks",
        "/v1/review-results",
    ] {
        get(
            &app,
            &auth,
            &with_profile(read, "recover"),
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    let mut headers = vec![("authorization", format!("Bearer {auth}"))];
    let post = |headers: Vec<(&'static str, String)>, body| {
        let app = app.clone();
        let path = path.clone();
        async move { http_json(&app, "POST", path, &headers, Some(body)).await.0 }
    };
    let valid = json!({"reasonCode":"incident"});
    headers.push(("if-match", "\"1\"".into()));
    assert_eq!(
        post(headers.clone(), valid.clone()).await,
        StatusCode::BAD_REQUEST
    );
    headers.pop();
    headers.push(("idempotency-key", "key".into()));
    assert_eq!(
        post(headers.clone(), valid.clone()).await,
        StatusCode::PRECONDITION_REQUIRED
    );
    for tag in ["\"01\"", "\"+1\""] {
        let mut noncanonical = headers.clone();
        noncanonical.push(("if-match", tag.into()));
        assert_eq!(
            post(noncanonical, valid.clone()).await,
            StatusCode::BAD_REQUEST
        );
    }
    headers.push(("if-match", "\"1\"".into()));
    for body in [
        json!({}),
        json!(["incident"]),
        json!({"reasonCode":{"incident":null}}),
        json!({"reasonCode":"free text"}),
        json!({"reasonCode":"incident","destination":"canary"}),
    ] {
        assert_eq!(
            post(headers.clone(), body).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    for extra in [
        (SOURCE_PROFILE_HEADER, "source"),
        (SOURCE_AUTHORIZATION_HEADER, "Bearer canary"),
        ("if-match", "\"2\""),
        ("idempotency-key", "other"),
    ] {
        let mut bad = headers.clone();
        bad.push((extra.0, extra.1.into()));
        assert_eq!(post(bad, valid.clone()).await, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        http_json(
            &app,
            "POST",
            format!("{path}?destination=canary"),
            &headers,
            Some(valid)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    idp.stop().await;
}

#[tokio::test]
async fn redelivery_fences_competing_commands_and_sends_only_the_original_wake() {
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let idp = MockIdp::start().await;
    let (unconfigured, service, _, _, _, _, db) =
        app_with_project(&idp, recovery_project(&idp)).await;
    let store = service.store();
    let (audit, capture) = CaseworkAudit::capture();
    let app = recovery_router(&idp, store, audit);
    let (request, event) = complete(&unconfigured, &db, &idp, "dead-canary").await;
    let auth = credential(&idp, "casework:recover", "human");
    let operator = credential(&idp, "casework:monitor", "human");
    let detail = format!("{DELIVERIES}/{event}");
    let state = || {
        db.query_one(
            "SELECT to_jsonb(d) FROM casework_review_completion_outbox d",
            &[],
        )
    };
    let original = dead_letter(store).await;
    let before: Value = state().await.unwrap().get(0);
    for (router, caller) in [(&app, &operator), (&unconfigured, &auth)] {
        assert!(get(router, caller, &detail, StatusCode::OK)
            .await
            .get("redeliveryGeneration")
            .is_none());
    }
    assert!(
        get(&app, &auth, DELIVERIES, StatusCode::OK).await["items"][0]
            .get("redeliveryGeneration")
            .is_none()
    );
    assert_eq!(
        get(&app, &auth, &detail, StatusCode::OK).await["redeliveryGeneration"],
        1
    );
    let reason = "receiver-recovered";
    assert_eq!(
        redeliver(&unconfigured, &auth, event, 1, "missing", reason).await,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        redeliver(&app, &auth, Uuid::new_v4(), 1, "missing", reason).await,
        StatusCode::NOT_FOUND
    );
    let start = capture.entries().len();
    let (a, b) = tokio::join!(
        redeliver(&app, &auth, event, 1, "a-canary", reason),
        redeliver(&app, &auth, event, 1, "b-canary", reason)
    );
    let accepted = StatusCode::NO_CONTENT;
    let stale = StatusCode::PRECONDITION_FAILED;
    assert!((a, b) == (accepted, stale) || (a, b) == (stale, accepted));
    let key = if a == accepted {
        "a-canary"
    } else {
        "b-canary"
    };
    let another = idp.mint_token(json!({
        "aud":AUDIENCE,"sub":"other-canary","registry_principal":"other-canary",
        "scope":"casework:recover","registry_actor_kind":"human"
    }));
    assert_eq!(
        redeliver(&app, &another, event, 1, key, reason).await,
        stale
    );
    let pending: Value = state().await.unwrap().get(0);
    assert_eq!(pending["state"], "pending");
    assert_eq!(pending["generation"], 2);
    assert_eq!(pending["attempt"], 0);
    assert!(pending["last_failure_class"].is_null());
    for field in [
        "request_id",
        "event_id",
        "recipient_binding",
        "destination_id",
        "retained_until",
    ] {
        assert_eq!(pending[field], before[field], "{field}");
    }
    assert_eq!(
        redeliver(&app, &auth, event, 1, key, "response-lost").await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        redeliver(&app, &auth, event, 2, key, reason).await,
        StatusCode::CONFLICT
    );
    assert_eq!(dead_letter(store).await, original);
    assert_eq!(redeliver(&app, &auth, event, 1, "old", reason).await, stale);
    assert_eq!(
        redeliver(&app, &auth, event, 1, key, reason).await,
        accepted
    );
    assert_eq!(
        get(&app, &auth, &detail, StatusCode::OK).await["redeliveryGeneration"],
        2
    );
    assert_eq!(
        redeliver(&app, &auth, event, 2, "next", "response-lost").await,
        accepted
    );

    let receiver = MockServer::start().await;
    Mock::given(wiremock::matchers::method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&receiver)
        .await;
    registry_casework::dispatch_review_completions_once_for_test(
        store.clone(),
        "destination-canary",
        receiver.uri(),
        "synthetic-test-key-not-for-use!!",
        registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
    )
    .await
    .unwrap();
    let observed = receiver.received_requests().await.unwrap();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].headers["webhook-id"], event.to_string());
    assert_eq!(
        observed[0].headers["registry-recipient-binding"],
        "recipient-canary"
    );
    assert!(observed[0].headers.contains_key("webhook-signature"));
    assert_eq!(observed[0].body_json::<Value>().unwrap(), json!(original));
    assert_eq!(
        redeliver(&app, &auth, event, 2, "next", "response-lost").await,
        accepted
    );
    assert_eq!(
        state().await.unwrap().get::<_, Value>(0)["state"],
        "delivered"
    );
    let logs = capture.entries();
    assert_eq!(
        logs[start..]
            .iter()
            .filter(|entry| entry["record"]["outcome"] == "queued")
            .count(),
        2
    );
    let rendered = serde_json::to_string(&logs[start..]).unwrap();
    assert!(rendered.contains(&capture.reference("completionEventId", &event.to_string())));
    assert!(
        rendered.contains("receiver-recovered")
            && rendered.contains("response-lost")
            && rendered.contains("replayed")
    );
    for raw in ["canary", &event.to_string(), &request.to_string()] {
        assert!(!rendered.contains(raw));
    }
    db.execute(
        "UPDATE casework_review_completion_outbox SET retained_until=now() WHERE event_id=$1",
        &[&event],
    )
    .await
    .unwrap();
    assert_eq!(
        redeliver(&app, &auth, event, 2, "next", "response-lost").await,
        StatusCode::NOT_FOUND
    );
    idp.stop().await;
}

#[tokio::test]
async fn redelivery_withholds_success_on_audit_failure_and_recovers_the_committed_change() {
    let idp = MockIdp::start().await;
    let (seed, service, _, _, _, _, db) = app_with_project(&idp, recovery_project(&idp)).await;
    let (_, event) = complete(&seed, &db, &idp, "audit-canary").await;
    let store = service.store();
    dead_letter(store).await;
    let auth = credential(&idp, "casework:recover", "human");
    for (accepted, expected, generation) in [
        (0, StatusCode::SERVICE_UNAVAILABLE, 1),
        (1, StatusCode::SERVICE_UNAVAILABLE, 2),
        (2, StatusCode::NO_CONTENT, 2),
    ] {
        let (audit, capture) = CaseworkAudit::capture();
        let app = recovery_router(&idp, store, audit);
        capture.refuse_after(accepted);
        assert_eq!(
            redeliver(&app, &auth, event, 1, "once", "incident").await,
            expected
        );
        assert_eq!(
            db.query_one(
                "SELECT generation FROM casework_review_completion_outbox",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            generation
        );
        if accepted == 2 {
            assert_eq!(capture.entries()[1]["record"]["outcome"], "replayed");
        }
    }
    idp.stop().await;
}

#[tokio::test]
async fn redelivery_reports_uncertainty_until_the_same_command_is_replayed() {
    let idp = MockIdp::start().await;
    let (seed, service, _, _, _, _, db) = app_with_project(&idp, recovery_project(&idp)).await;
    let (_, event) = complete(&seed, &db, &idp, "commit-canary").await;
    let store = service.store();
    dead_letter(store).await;
    let (audit, capture) = CaseworkAudit::capture();
    let app = recovery_router(&idp, store, audit);
    let auth = credential(&idp, "casework:recover", "human");
    capture.lose_next_commit_acknowledgment();
    // A redelivery writes no review history event to prove an uncertain
    // commit. Only the exact replay can recover its idempotency receipt.
    for (status, outcome) in [
        (StatusCode::SERVICE_UNAVAILABLE, "unfinished"),
        (StatusCode::NO_CONTENT, "replayed"),
    ] {
        let start = capture.entries().len();
        assert_eq!(
            redeliver(&app, &auth, event, 1, "once", "incident").await,
            status
        );
        let entries = capture.entries();
        let pair = &entries[start..];
        assert_eq!(pair.len(), 2);
        assert_eq!(pair[0]["correlation"], pair[1]["correlation"]);
        assert_eq!(pair[1]["record"]["outcome"], outcome);
    }
    let row = db
        .query_one(
            "SELECT generation FROM casework_review_completion_outbox WHERE event_id=$1",
            &[&event],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 2);
    idp.stop().await;
}
