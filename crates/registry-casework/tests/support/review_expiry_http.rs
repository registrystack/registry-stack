// SPDX-License-Identifier: Apache-2.0
//! Submitted snapshots, real Casework HTTP and a disposable PostgreSQL schema.
//! The test issuer supplies identities. No source provider supplies the facts.
use super::*;
use chrono::{TimeDelta, Utc};

#[path = "cross_office_http.rs"]
mod cross_office_http;

fn municipal_project() -> CaseworkProject {
    CaseworkProject::read(
        "casework.yaml",
        include_bytes!("../../../../products/casework/examples/municipal-review/casework.yaml"),
    )
    .unwrap()
    .value
}

fn policies(issuer: &str) -> CaseworkProject {
    let mut project = project(issuer);
    for producer in &mut project.trusted_producers {
        producer.source_namespaces = vec!["events".into()];
        producer.review_policies = vec!["street_event".into(), "fire_safety".into()];
    }
    project.trusted_producers[0].completion = Some(ReviewCompletionDestinationPolicy {
        destination_id: "registry-completion".into(),
        recipient_binding: "registry-service".into(),
    });
    // These variants exercise an alternate producer, test directory and
    // completion outbox. The exact example bindings run separately below.
    project.review_policies = municipal_project().review_policies;
    for policy in &mut project.review_policies {
        policy.stages[0].queue = "review".into();
    }
    project
}

fn subject(id: String, revision: u64) -> SubjectBinding {
    let facts = json!({"recordId":id,"revision":revision,"venue":"East Hall","day":"2027-05-04"});
    let bytes = registry_platform_canonical_json::canonicalize_json(&facts).unwrap();
    SubjectBinding {
        source: "events".into(),
        subject_type: "application".into(),
        id,
        version: revision.to_string(),
        digest: ContentDigest::for_bytes(&bytes),
    }
}

fn submission(
    idp: &MockIdp,
    reference: &str,
    office: bool,
    seconds: u32,
) -> TimedReviewCreateRequest {
    let issuer = idp.issuer();
    let mut request = review_request_for_subject(reference, reference, &issuer);
    request.subject = subject(Uuid::new_v4().to_string(), 1);
    let project = policies(&issuer);
    let policy = if office {
        "fire_safety"
    } else {
        "street_event"
    };
    request.policy = project.compile_policy(policy).unwrap().binding().into();
    let mut snapshot = json!({"venue":"East Hall","day":"2027-05-04"});
    if !office {
        snapshot["band"] = json!("higher");
    }
    request.context = ReviewContext::Submitted { snapshot };
    request.first_submitted_at = Some(Utc::now() - TimeDelta::days(60));
    TimedReviewCreateRequest {
        request,
        expires_after_seconds: seconds,
    }
}

async fn post(
    app: &axum::Router,
    idp: &MockIdp,
    path: &str,
    key: &str,
    body: &Value,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(path, "producer"))
                .header("authorization", format!("Bearer {}", token(idp)))
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", key)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn timed_admission_binds_the_duration_and_recovery_cannot_restart_it() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
    let timed = submission(&idp, "request", false, 2592000);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let body = serde_json::to_value(&timed).unwrap();
    for (path, value) in [
        ("/expiresAfterSeconds", json!(0)),
        ("/request/initiator", json!(null)),
        ("/request/initiator/issuer", json!("https://other.invalid")),
        ("/request/initiator/principalClaim", json!("sub")),
        (
            "/request/context/snapshot",
            json!({"venue":"East Hall","day":"2027-05-04","band":"higher","socialLevel":3}),
        ),
    ] {
        let mut bad = body.clone();
        *bad.pointer_mut(path).unwrap() = value;
        let response = post(&app, &idp, TIMED_REVIEW_REQUESTS_PATH, "bad", &bad).await;
        assert!(response.status().is_client_error(), "{path}");
    }
    let mut original = None;
    for (key, status) in [
        ("one", StatusCode::CREATED),
        ("one", StatusCode::OK),
        ("two", StatusCode::OK),
    ] {
        let response = post(&app, &idp, TIMED_REVIEW_REQUESTS_PATH, key, &body).await;
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[REVIEW_PRODUCER_HEADER], "registry");
        let value: TimedReviewRequestAccepted =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        value.check_duration(2592000).unwrap();
        assert_eq!(value.accepted.submission_digest, digest);
        assert_eq!(value.accepted.subject, timed.request.subject);
        assert_eq!(value, *original.get_or_insert_with(|| value.clone()));
    }
    for (field, replacement) in [
        ("/expiresAfterSeconds", json!(30)),
        ("/request/context/snapshot/band", json!("lower")),
        ("/request/initiator/subject", json!("substitute")),
        (
            "/request/subject/digest",
            json!(ContentDigest::for_bytes(b"other")),
        ),
    ] {
        let mut changed = body.clone();
        *changed.pointer_mut(field).unwrap() = replacement;
        for key in ["one", "third"] {
            assert_eq!(
                post(&app, &idp, TIMED_REVIEW_REQUESTS_PATH, key, &changed)
                    .await
                    .status(),
                StatusCode::CONFLICT,
                "{field}"
            );
        }
    }
    assert_eq!(
        post(
            &app,
            &idp,
            REVIEW_REQUESTS_PATH,
            "untimed",
            &body["request"]
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let accepted = original.unwrap();
    let path = review_expiry_path(accepted.accepted.request_id);
    let binding = serde_json::to_value(&accepted).unwrap();
    let mut external_clock = binding.clone();
    external_clock["now"] = json!(accepted.due_at + TimeDelta::days(30));
    assert!(post(&app, &idp, &path, "forged-clock", &external_clock)
        .await
        .status()
        .is_client_error());
    assert_eq!(
        post(&app, &idp, &path, "check", &binding).await.status(),
        StatusCode::ACCEPTED
    );
    for path in [
        "/accepted/subject/version",
        "/accepted/policy/version",
        "/accepted/submissionDigest",
        "/dueAt",
    ] {
        let mut wrong = binding.clone();
        *wrong.pointer_mut(path).unwrap() = match path {
            "/dueAt" => json!(accepted.due_at - TimeDelta::days(1)),
            "/accepted/submissionDigest" => json!(ContentDigest::for_bytes(b"other")),
            _ => json!("7"),
        };
        let response = post(
            &app,
            &idp,
            &review_expiry_path(accepted.accepted.request_id),
            "check",
            &wrong,
        )
        .await;
        assert!(response.status().is_client_error(), "{path}");
    }
    let row=db.query_one("SELECT r.created_at,t.deadline_at FROM casework_review_requests r JOIN casework_review_tasks t USING(request_id) WHERE t.state='open'",&[]).await.unwrap();
    assert_eq!(row.get::<_, chrono::DateTime<Utc>>(0), accepted.created_at);
    assert_eq!(row.get::<_, chrono::DateTime<Utc>>(1), accepted.due_at);
}

use registry_casework_client::{ReviewResultResponse, TimedReviewResultResponse};

fn approve() -> ReviewTaskDecisionRequest {
    ReviewTaskDecisionRequest {
        decision: DecisionKind::Approve {
            outcome: "approved".into(),
            public_reason: None,
        },
    }
}

fn answer(outcome: &str, result: Option<Value>) -> ReviewTaskDecisionRequest {
    ReviewTaskDecisionRequest {
        decision: DecisionKind::Answer {
            outcome: outcome.into(),
            reason: Some("Private assessment".into()),
            public_reason: None,
            result,
        },
    }
}

fn facts() -> Value {
    json!({"access":"clear","capacity":240,"conditions":"Keep that exit clear"})
}

fn available(reply: TimedReviewResultResponse) -> TimedReviewResult {
    let ReviewResultResponse::Available(result) = reply else {
        panic!("expected retained terminal result");
    };
    result.value
}

async fn admit(
    client: &CaseworkClient,
    producer: &BearerToken,
    request: &TimedReviewCreateRequest,
) -> TimedReviewRequestAccepted {
    let auth = || CaseworkAuth::new(producer, "producer");
    let policy = client
        .timed_review_policy(auth(), &request.request.policy.id)
        .await
        .unwrap()
        .value;
    assert!(request.request.policy.matches(&policy.binding()));
    let digest = timed_submission_digest("registry", "events", request).unwrap();
    let accepted = client
        .create_or_recover_timed_review_request(
            auth(),
            &request.request.requester_reference,
            request,
            &digest,
        )
        .await
        .unwrap()
        .value;
    let read = client
        .review_request(auth(), accepted.accepted.request_id)
        .await
        .unwrap()
        .value;
    assert_eq!(read.subject, request.request.subject);
    assert_eq!(read.submission_digest, digest);
    assert_eq!(read.created_at, accepted.created_at);
    assert!(matches!(
        client
            .settle_review_expiry(auth(), &accepted)
            .await
            .unwrap(),
        ReviewResultResponse::Pending { .. }
    ));
    accepted
}

async fn claim(
    client: &CaseworkClient,
    reviewer: &BearerToken,
    binding: &TimedReviewRequestAccepted,
) -> ReviewTask {
    let auth = || CaseworkAuth::new(reviewer, "staff");
    let available = client
        .review_tasks(auth(), &ReviewStaffingQuery::default())
        .await
        .unwrap()
        .value;
    let task = available
        .items
        .iter()
        .find(|t| t.request_id == binding.accepted.request_id)
        .unwrap();
    assert_eq!(task.deadline_at, Some(binding.due_at));
    assert_eq!(task.received_at, binding.created_at);
    client
        .claim_review_task(auth(), task.task_id, task.revision, "open")
        .await
        .unwrap()
        .value
}

async fn wait_until(db: &tokio_postgres::Client, due_at: chrono::DateTime<Utc>) {
    db.query_one("SELECT pg_sleep(GREATEST(0,extract(epoch from ($1::timestamptz-clock_timestamp())))::double precision)",&[&due_at]).await.unwrap();
}

#[tokio::test]
async fn reassignment_preserves_original_initiator_projection_and_deadline() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
    db.execute("INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('review-team',$1,'initiator','staff')",&[&idp.issuer()]).await.unwrap();
    let (client, server) = native_review_client(app).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let first = human_token(&idp, "reviewer", "staff");
    let colleague = human_token(&idp, "colleague", "staff");
    let initiator = human_token(&idp, "initiator", "staff");
    let supervisor = human_token(&idp, "supervisor", "supervisor");
    let supervise = || CaseworkAuth::new(&supervisor, "supervisor");
    let producer_auth = || CaseworkAuth::new(&producer, "producer");
    let request = submission(&idp, "cover", false, 2592000);
    let binding = admit(&client, &producer, &request).await;
    let open = client
        .review_tasks(
            CaseworkAuth::new(&first, "staff"),
            &ReviewStaffingQuery::default(),
        )
        .await
        .unwrap()
        .value
        .items
        .pop()
        .unwrap();
    assert!(client
        .claim_review_task(
            CaseworkAuth::new(&initiator, "staff"),
            open.task_id,
            open.revision,
            "own"
        )
        .await
        .is_err());
    let held = claim(&client, &first, &binding).await;
    let task = held.task_id;
    let transfer = |name: &str| AssignmentRequest {
        assignee: IssuerPrincipal {
            issuer: idp.issuer(),
            subject: name.into(),
        },
        reason: Some("Duty rota".into()),
    };
    assert!(client
        .assign_review_task(
            supervise(),
            task,
            held.revision,
            "self",
            &transfer("initiator")
        )
        .await
        .is_err());
    let reassigned = client
        .assign_review_task(
            supervise(),
            task,
            held.revision,
            "cover",
            &transfer("colleague"),
        )
        .await
        .unwrap()
        .value;
    assert_eq!(reassigned.deadline_at, Some(binding.due_at));
    assert_eq!(reassigned.request_id, binding.accepted.request_id);
    for who in [&first, &initiator] {
        assert!(client
            .decide_review_task(
                CaseworkAuth::new(who, "staff"),
                task,
                reassigned.revision,
                "stale",
                &approve()
            )
            .await
            .is_err());
    }
    let staff = || CaseworkAuth::new(&colleague, "staff");
    let view = client
        .review_task_context(staff(), task)
        .await
        .unwrap()
        .value;
    assert_eq!(view.subject, binding.accepted.subject);
    assert_eq!(view.policy, binding.accepted.policy);
    let ReviewTaskContextData::Submitted { snapshot } = view.context else {
        panic!()
    };
    assert_eq!(
        snapshot,
        json!({"venue":"East Hall","day":"2027-05-04","band":"higher"})
    );
    let refuse = ReviewTaskDecisionRequest {
        decision: DecisionKind::Reject {
            outcome: "rejected".into(),
            reason: Some("Internal only".into()),
            public_reason: Some("Required exit is blocked".into()),
            result: None,
        },
    };
    client
        .decide_review_task(staff(), task, reassigned.revision, "reject", &refuse)
        .await
        .unwrap();
    let result = available(
        client
            .timed_review_result(producer_auth(), &binding)
            .await
            .unwrap(),
    );
    assert_eq!(result.status, ReviewResultStatus::Rejected);
    assert_eq!(
        result.public_reason.as_deref(),
        Some("Required exit is blocked")
    );
    assert!(!serde_json::to_string(&result)
        .unwrap()
        .contains("Internal only"));
    server.abort();
}

#[tokio::test]
async fn office_answer_is_one_closed_response_and_never_grants_approval() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, _) = app_with_project(&idp, policies(&idp.issuer())).await;
    let (client, server) = native_review_client(app).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let reviewer = human_token(&idp, "reviewer", "staff");
    let staff = || CaseworkAuth::new(&reviewer, "staff");
    let auth = || CaseworkAuth::new(&producer, "producer");
    for (outcome, expected) in [("found", Some(facts())), ("unable", None)] {
        let binding = admit(&client, &producer, &submission(&idp, outcome, true, 300)).await;
        let held = claim(&client, &reviewer, &binding).await;
        let task = held.task_id;
        let view = client
            .review_task_context(staff(), task)
            .await
            .unwrap()
            .value;
        let ReviewTaskContextData::Submitted { snapshot } = view.context else {
            panic!()
        };
        assert_eq!(snapshot, json!({"venue":"East Hall","day":"2027-05-04"}));
        let policy = client
            .review_policy(staff(), "fire_safety")
            .await
            .unwrap()
            .value;
        assert_eq!(policy.purpose, ReviewPurpose::Answer);
        assert_eq!(
            policy.result_schema.as_ref().unwrap()["required"],
            json!(["access", "capacity", "conditions"])
        );
        client
            .save_review_task_draft(
                staff(),
                task,
                held.revision,
                "draft",
                &registry_casework_client::ReviewTaskDraftInput {
                    body: json!({"access":"clear"}),
                },
            )
            .await
            .unwrap();
        let rev = client
            .review_task(staff(), task)
            .await
            .unwrap()
            .value
            .revision;
        for (key, bad) in [
            ("approve", approve()),
            ("partial", answer("found", Some(json!({"access":"clear"})))),
            (
                "extra",
                answer(
                    "found",
                    Some(
                        json!({"access":"clear","capacity":240,"conditions":"Clear","undisclosed":true}),
                    ),
                ),
            ),
            (
                "bad-type",
                answer(
                    "found",
                    Some(json!({"access":"clear","capacity":"240","conditions":"Clear"})),
                ),
            ),
        ] {
            assert!(client
                .decide_review_task(staff(), task, rev, key, &bad)
                .await
                .is_err());
        }
        assert!(matches!(
            client.timed_review_result(auth(), &binding).await.unwrap(),
            ReviewResultResponse::Pending { .. }
        ));
        let decision = answer(outcome, expected.clone());
        client
            .decide_review_task(staff(), task, rev, "answer", &decision)
            .await
            .unwrap();
        let terminal = available(client.timed_review_result(auth(), &binding).await.unwrap());
        assert_eq!(terminal.status, ReviewResultStatus::Answered);
        assert_eq!(terminal.outcome.as_deref(), Some(outcome));
        assert_eq!(terminal.result, expected);
        assert!(!serde_json::to_string(&terminal)
            .unwrap()
            .contains("Private assessment"));
        assert_eq!(
            terminal,
            available(client.settle_review_expiry(auth(), &binding).await.unwrap())
        );
    }
    server.abort();
}

async fn assert_single_expiry(
    db: &tokio_postgres::Client,
    binding: &TimedReviewRequestAccepted,
    result: &TimedReviewResult,
) {
    assert_eq!(result.status, TimedReviewResultStatus::Expired);
    assert_eq!(result.outcome, None);
    assert_eq!(result.result, None);
    assert_eq!(result.public_reason, None);
    assert!(result.completed_at >= binding.due_at);
    result.check_for(binding).unwrap();
    let row = db
        .query_one(
            "SELECT r.lifecycle,r.terminal_at,
        (SELECT count(*) FROM casework_review_results WHERE request_id=$1),
        (SELECT count(*) FROM casework_review_terminal_events WHERE request_id=$1),
        (SELECT count(*) FROM casework_review_decisions WHERE request_id=$1),
        (SELECT count(*) FROM casework_review_tasks WHERE request_id=$1 AND state<>'closed'),
        (SELECT count(*) FROM casework_review_completion_outbox WHERE request_id=$1),
        (SELECT count(*) FROM casework_review_history WHERE request_id=$1 AND kind='review-expired')
        FROM casework_review_requests r WHERE request_id=$1",
            &[&binding.accepted.request_id],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "expired");
    assert_eq!(row.get::<_, chrono::DateTime<Utc>>(1), result.completed_at);
    for (index, count) in [(2, 1), (3, 1), (4, 0), (5, 0), (6, 1), (7, 1)] {
        assert_eq!(row.get::<_, i64>(index), count);
    }
}

#[tokio::test]
async fn late_answer_or_approval_expires_under_the_request_lock_even_without_a_wake() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, mut db) = app_with_project(&idp, policies(&idp.issuer())).await;
    let (client, server) = native_review_client(app).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let reviewer = human_token(&idp, "reviewer", "staff");
    let staff = || CaseworkAuth::new(&reviewer, "staff");
    let auth = || CaseworkAuth::new(&producer, "producer");
    let mut tasks = Vec::new();
    for (name, office, decision) in [
        ("approval", false, approve()),
        ("office", true, answer("found", Some(facts()))),
    ] {
        let mut timed = submission(&idp, name, office, 5);
        timed.request.first_submitted_at = Some(Utc::now() + TimeDelta::days(60));
        let binding = admit(&client, &producer, &timed).await;
        let held = claim(&client, &reviewer, &binding).await;
        tasks.push((binding, held, decision));
    }
    let due = tasks.last().unwrap().0.due_at;
    // The first HTTP decision reaches the provider before due, but waits on
    // this transaction. A timestamp taken at transaction entry would accept it.
    let tx = db.transaction().await.unwrap();
    let (binding, held, decision) = &tasks[0];
    tx.query_one(
        "SELECT request_id FROM casework_review_requests WHERE request_id=$1 FOR UPDATE",
        &[&binding.accepted.request_id],
    )
    .await
    .unwrap();
    let unlock = async {
        loop {
            let row = tx
                .query_one(
                    "SELECT clock_timestamp()<$1, EXISTS(
                SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                    &[&binding.due_at],
                )
                .await
                .unwrap();
            assert!(
                row.get::<_, bool>(0),
                "the HTTP decision must be waiting before due"
            );
            if row.get::<_, bool>(1) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tx.query_one("SELECT pg_sleep(GREATEST(0,extract(epoch from ($1::timestamptz-clock_timestamp())))::double precision)",&[&due]).await.unwrap();
        tx.commit().await.unwrap();
    };
    let (late, ()) = tokio::join!(
        client.decide_review_task(
            staff(),
            held.task_id,
            held.revision,
            "held-before-due",
            decision
        ),
        unlock
    );
    assert!(
        matches!(late, Err(CaseworkClientError::Problem { status: 404, .. })),
        "{late:?}"
    );
    for (binding, held, decision) in tasks {
        let late = client
            .decide_review_task(staff(), held.task_id, held.revision, "late", &decision)
            .await;
        assert!(
            matches!(late, Err(CaseworkClientError::Problem { status: 404, .. })),
            "{late:?}"
        );
        let result = available(client.timed_review_result(auth(), &binding).await.unwrap());
        assert_single_expiry(&db, &binding, &result).await;
        let (one, two) = tokio::join!(
            client.settle_review_expiry(auth(), &binding),
            client.settle_review_expiry(auth(), &binding)
        );
        assert_eq!(available(one.unwrap()), result);
        assert_eq!(available(two.unwrap()), result);
        // Probe the database constraint at exact equality in a rollback-only transaction.
        let tx = db.transaction().await.unwrap();
        tx.execute(
            "UPDATE casework_review_requests SET terminal_at=expires_at WHERE request_id=$1",
            &[&binding.accepted.request_id],
        )
        .await
        .unwrap();
        let err = tx
            .execute(
                "UPDATE casework_review_requests SET lifecycle='approved' WHERE request_id=$1",
                &[&binding.accepted.request_id],
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.as_db_error().unwrap().constraint(),
            Some("casework_review_requests_expiry_check")
        );
        tx.rollback().await.unwrap();
    }
    server.abort();
}

#[tokio::test]
async fn owner_settlement_and_maintenance_are_idempotent_and_preserve_pre_deadline_evidence() {
    let idp = MockIdp::start().await;
    let (app, service, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
    let (client, server) = native_review_client(app).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let reviewer = human_token(&idp, "reviewer", "staff");
    let staff = || CaseworkAuth::new(&reviewer, "staff");
    let auth = || CaseworkAuth::new(&producer, "producer");
    let mut on_time = Vec::new();
    for (name, office, decision) in [
        ("decision", false, approve()),
        ("office", true, answer("found", Some(facts()))),
    ] {
        let binding = admit(&client, &producer, &submission(&idp, name, office, 3)).await;
        let held = claim(&client, &reviewer, &binding).await;
        client
            .decide_review_task(staff(), held.task_id, held.revision, "decide", &decision)
            .await
            .unwrap();
        on_time.push((binding, office));
    }
    let unanswered = admit(&client, &producer, &submission(&idp, "unanswered", true, 3)).await;
    let missed = admit(&client, &producer, &submission(&idp, "missed", false, 3)).await;
    let withdrawn = admit(
        &client,
        &producer,
        &submission(&idp, "delayed-withdrawal", false, 3),
    )
    .await;
    wait_until(&db, withdrawn.due_at).await;
    for (binding, office) in on_time {
        let result = available(client.settle_review_expiry(auth(), &binding).await.unwrap());
        assert!(result.completed_at < binding.due_at);
        assert_eq!(
            result.status,
            if office {
                ReviewResultStatus::Answered
            } else {
                ReviewResultStatus::Approved
            }
        );
        assert_eq!(
            result,
            available(client.timed_review_result(auth(), &binding).await.unwrap())
        );
        let ReviewResultResponse::Available(ordinary) = client
            .review_result(auth(), &binding.accepted)
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(ordinary.value.result_id, result.result_id);
    }
    let (one, two) = tokio::join!(
        client.settle_review_expiry(auth(), &unanswered),
        client.settle_review_expiry(auth(), &unanswered)
    );
    let winner = available(one.unwrap());
    assert_eq!(winner, available(two.unwrap()));
    assert_single_expiry(&db, &unanswered, &winner).await;
    let cancel = ReviewCancelRequest {
        subject: withdrawn.accepted.subject.clone(),
        reason: "Withdraw".into(),
    };
    let ReviewCancelResponse::AlreadyTerminal { result } = client
        .cancel_timed_review_request(auth(), &withdrawn, "withdraw", &cancel)
        .await
        .unwrap()
        .value
    else {
        panic!()
    };
    assert_single_expiry(&db, &withdrawn, &result).await;
    assert_eq!(service.process_due_review_clocks(10).await.unwrap(), 1);
    assert_eq!(service.process_due_review_clocks(10).await.unwrap(), 0);
    let expired = available(client.timed_review_result(auth(), &missed).await.unwrap());
    assert_single_expiry(&db, &missed, &expired).await;

    // This disposable schema shortens evidence retention only after the
    // immutable deadline result has been observed. Neither lookup may infer
    // the lost result from a 410 or its tombstone.
    for statement in [
        "UPDATE casework_review_results SET available_until=now() WHERE request_id=$1",
        "UPDATE casework_review_terminal_events SET retained_until=now() WHERE request_id=$1",
        "UPDATE casework_review_completion_outbox SET retained_until=now() WHERE request_id=$1",
        "UPDATE casework_review_requests SET result_available_until=now() WHERE request_id=$1",
    ] {
        assert_eq!(
            db.execute(statement, &[&missed.accepted.request_id])
                .await
                .unwrap(),
            1
        );
    }
    service.erase_expired_reviews().await.unwrap();
    for reply in [
        client.timed_review_result(auth(), &missed).await,
        client.settle_review_expiry(auth(), &missed).await,
    ] {
        assert!(
            matches!(reply, Ok(ReviewResultResponse::Expired { .. })),
            "{reply:?}"
        );
    }
    server.abort();
}

#[tokio::test]
async fn supersession_and_withdrawal_are_distinct_and_bound_to_the_exact_round() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, _) = app_with_project(&idp, policies(&idp.issuer())).await;
    let (client, server) = native_review_client(app).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let timed = submission(&idp, "original", false, 3600);
    let first = admit(&client, &producer, &timed).await;
    // A second legitimate producer with the same issuer and subject has
    // no authority under this profile over another producer's binding.
    let alternate = BearerToken::new(alternate_producer_token(&idp)).unwrap();
    let other = || CaseworkAuth::new(&alternate, "producer-alternate");
    assert!(matches!(
        client.settle_review_expiry(other(), &first).await.unwrap(),
        ReviewResultResponse::ConcealedOrUnknown { .. }
    ));
    assert!(matches!(
        client.timed_review_result(other(), &first).await.unwrap(),
        ReviewResultResponse::ConcealedOrUnknown { .. }
    ));
    assert!(client
        .review_acceptance(other(), &first.accepted)
        .await
        .is_err());
    let before = client
        .review_acceptance(auth(), &first.accepted)
        .await
        .unwrap()
        .value;
    assert_eq!(before.timed_binding(), Some(first.clone()));
    assert_eq!(before.available_until, None);
    assert!(before.recovery_deadline > before.created_at);
    let mut changed = timed.clone();
    changed.request.requester_reference = "replacement".into();
    changed.request.subject = subject(first.accepted.subject.id.clone(), 2);
    let next = admit(&client, &producer, &changed).await;
    let old = available(client.settle_review_expiry(auth(), &first).await.unwrap());
    assert_eq!(old.status, ReviewResultStatus::Superseded);
    let after = client
        .review_acceptance(auth(), &first.accepted)
        .await
        .unwrap()
        .value;
    assert_eq!(after.recovery_deadline, before.recovery_deadline);
    assert_eq!(after.available_until, Some(old.available_until));
    let wrong = ReviewCancelRequest {
        subject: first.accepted.subject.clone(),
        reason: "old subject".into(),
    };
    assert!(client
        .cancel_timed_review_request(auth(), &next, "stale", &wrong)
        .await
        .is_err());
    let withdraw = ReviewCancelRequest {
        subject: next.accepted.subject.clone(),
        reason: "withdraw".into(),
    };
    let confirmed = client
        .cancel_timed_review_request(auth(), &next, "withdraw", &withdraw)
        .await
        .unwrap()
        .value;
    let ReviewCancelResponse::Cancelled { result } = confirmed.clone() else {
        panic!()
    };
    assert_eq!(result.status, ReviewResultStatus::Cancelled);
    assert_eq!(
        confirmed,
        client
            .cancel_timed_review_request(auth(), &next, "withdraw", &withdraw)
            .await
            .unwrap()
            .value
    );
    let check = client
        .cancel_timed_review_request(auth(), &next, "replacement", &withdraw)
        .await
        .unwrap()
        .value;
    assert!(matches!(check,ReviewCancelResponse::AlreadyTerminal {result:prior} if prior==result));
    assert_eq!(
        available(client.settle_review_expiry(auth(), &next).await.unwrap()),
        result
    );
    let untimed = submission(&idp, "unlimited", false, 3600).request;
    let digest = submission_digest("registry", "events", &untimed).unwrap();
    let ordinary = client
        .create_or_recover_review_request(auth(), "ordinary", &untimed, &digest)
        .await
        .unwrap()
        .value;
    let admission = client
        .review_acceptance(auth(), &ordinary)
        .await
        .unwrap()
        .value;
    assert!(admission.timed_binding().is_none());
    assert_eq!(admission.available_until, None);
    assert_eq!(
        admission.created_at,
        client
            .review_request(auth(), ordinary.request_id)
            .await
            .unwrap()
            .value
            .created_at
    );
    let forged = TimedReviewRequestAccepted {
        accepted: ordinary,
        created_at: admission.created_at,
        due_at: admission.created_at + TimeDelta::seconds(1),
    };
    assert!(matches!(
        client.settle_review_expiry(auth(), &forged).await.unwrap(),
        ReviewResultResponse::ConcealedOrUnknown { .. }
    ));
    server.abort();
}

fn restart_with_project(
    idp: &MockIdp,
    store: &PostgresStore,
    project: CaseworkProject,
) -> axum::Router {
    project.check().unwrap();
    let authenticator =
        CaseworkAuthenticator::new(&project, vec![issuer_verifier("main", idp, false)]).unwrap();
    router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service: CaseworkService::new(store.clone(), project.clone(), []).unwrap(),
        authenticator: Arc::new(authenticator),
        project: Arc::new(project),
    })
}

#[tokio::test]
async fn retained_results_and_feed_require_current_policy_and_namespace_grants_in_both_modes() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (app, service, _, _, _, _, _) = app_with_project(&idp, project.clone()).await;
    let (client, server) = native_review_client(app).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let timed = admit(&client, &producer, &submission(&idp, "timed", false, 600)).await;
    let original = submission(&idp, "ordinary", false, 600).request;
    let digest = submission_digest("registry", "events", &original).unwrap();
    let ordinary = client
        .create_or_recover_review_request(auth(), "ordinary", &original, &digest)
        .await
        .unwrap()
        .value;
    let allowed = admit(&client, &producer, &submission(&idp, "allowed", true, 600)).await;
    for accepted in [&timed.accepted, &ordinary, &allowed.accepted] {
        client
            .cancel_review_request(
                auth(),
                accepted,
                "withdraw",
                &ReviewCancelRequest {
                    subject: accepted.subject.clone(),
                    reason: "Withdraw".into(),
                },
            )
            .await
            .unwrap();
    }
    let page = client
        .review_results(auth(), &Default::default())
        .await
        .unwrap()
        .value;
    assert_eq!(page.items.len(), 3);
    let old_cursor = page.items[0].event_id;
    server.abort();
    for revoke_policy in [true, false] {
        let mut current = project.clone();
        if revoke_policy {
            current.trusted_producers[0].review_policies = vec!["fire_safety".into()];
        } else {
            current.trusted_producers[0].source_namespaces = vec!["other".into()];
        }
        let (client, server) =
            native_review_client(restart_with_project(&idp, service.store(), current)).await;
        for binding in [&timed.accepted, &ordinary] {
            assert!(matches!(
                client.review_acceptance(auth(), binding).await,
                Err(CaseworkClientError::Problem { status: 404, .. })
            ));
            assert!(matches!(
                client.review_result(auth(), binding).await.unwrap(),
                ReviewResultResponse::ConcealedOrUnknown { .. }
            ));
            assert!(client
                .review_request(auth(), binding.request_id)
                .await
                .is_err());
        }
        assert!(matches!(
            client.settle_review_expiry(auth(), &timed).await.unwrap(),
            ReviewResultResponse::ConcealedOrUnknown { .. }
        ));
        assert!(matches!(
            client
                .lookup_review_acceptance(auth(), "ordinary", &original, &digest)
                .await,
            Err(CaseworkClientError::Problem { status: 404, .. })
        ));
        assert!(client
            .create_or_recover_review_request(auth(), "ordinary", &original, &digest)
            .await
            .is_err());
        let page = client
            .review_results(auth(), &Default::default())
            .await
            .unwrap()
            .value;
        assert_eq!(page.items.len(), usize::from(revoke_policy));
        if revoke_policy {
            assert_eq!(page.items[0].request_id, allowed.accepted.request_id);
            assert!(client
                .timed_review_policy(auth(), "street_event")
                .await
                .is_err());
            assert!(client
                .timed_review_policy(auth(), "fire_safety")
                .await
                .is_ok());
        }
        let old_page = registry_casework_client::ReviewPageQuery {
            cursor: Some(old_cursor),
            limit: None,
        };
        assert!(client.review_results(auth(), &old_page).await.is_err());
        server.abort();
    }
}

#[tokio::test]
async fn unavailable_owner_yields_no_terminal_evidence_and_restart_recovers_the_same_deadline() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (app, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let (client, server) = native_review_client(app.clone()).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let request = submission(&idp, "unanswered", true, 2);
    let binding = admit(&client, &producer, &request).await;
    drop(client);
    server.abort();
    // Close the listener before opening a client connection to it. No server
    // response may be mistaken for a terminal result while the owner is down.
    let (offline, listener) = native_review_client(app).await;
    listener.abort();
    let _ = listener.await;
    wait_until(&db, binding.due_at).await;
    assert!(matches!(
        offline.settle_review_expiry(auth(), &binding).await,
        Err(CaseworkClientError::Transport { .. })
    ));
    let (client, server) =
        native_review_client(restart_with_project(&idp, service.store(), project)).await;
    let recovered = client
        .create_or_recover_timed_review_request(
            auth(),
            "unanswered",
            &request,
            &binding.accepted.submission_digest,
        )
        .await
        .unwrap()
        .value;
    assert_eq!(recovered, binding);
    let expired = available(client.settle_review_expiry(auth(), &binding).await.unwrap());
    assert_single_expiry(&db, &binding, &expired).await;
    server.abort();
}

#[tokio::test]
async fn municipal_examples_keep_their_signed_policy_bindings_for_decisions_answers_and_expiry() {
    use super::municipal_http::{bearer, municipal_router, ISSUER, MUNICIPAL};
    let idp = MockIdp::start().await;
    let project = municipal_project();
    project.check().unwrap();
    let (app, db) = municipal_router(&idp, &project).await;
    let (client, server) = native_review_client(app).await;
    let worker = "permit-worker";
    let producer = bearer(
        &idp,
        worker,
        worker,
        "service",
        "casework:request",
        MUNICIPAL,
    );
    let auth = || CaseworkAuth::new(&producer, "producer");
    let public = "🟢".repeat(500);
    let refusal = |text: String| ReviewTaskDecisionRequest {
        decision: DecisionKind::Reject {
            outcome: "rejected".into(),
            reason: Some("Internal only".into()),
            public_reason: Some(text),
            result: None,
        },
    };
    let approved = TimedReviewResultStatus::from(ReviewResultStatus::Approved);
    let answered = TimedReviewResultStatus::from(ReviewResultStatus::Answered);
    let rejected = TimedReviewResultStatus::from(ReviewResultStatus::Rejected);
    let expired = TimedReviewResultStatus::Expired;
    for (office, expected, decision) in [
        (false, approved, approve()),
        (false, rejected, refusal(public.clone())),
        (true, answered, answer("found", Some(facts()))),
        (false, expired, approve()),
        (true, expired, answer("found", Some(facts()))),
    ] {
        let (policy, team) = if office {
            ("fire_safety", "fire-office")
        } else {
            ("street_event", "permit-office")
        };
        let staff_token = |person| bearer(&idp, team, person, "human", "casework:staff", MUNICIPAL);
        let officer = staff_token("officer");
        let initiator = staff_token("initiator");
        let staff = || CaseworkAuth::new(&officer, "staff");
        let seconds = if expected == expired { 5 } else { 2_592_000 };
        let mut timed = submission(&idp, &Uuid::new_v4().to_string(), office, seconds);
        // Producer timestamps on either side of the owner clock must not
        // start, extend or shorten an elapsed review deadline.
        if office {
            timed.request.first_submitted_at = Some(Utc::now() + TimeDelta::days(60));
        }
        timed.request.policy = project.compile_policy(policy).unwrap().binding().into();
        timed.request.initiator = Some(HumanIdentity {
            issuer: ISSUER.into(),
            principal_claim: "sub".into(),
            subject: "initiator".into(),
        });
        let accepted = admit(&client, &producer, &timed).await;
        let read = client
            .review_acceptance(auth(), &accepted.accepted)
            .await
            .unwrap()
            .value;
        assert_eq!(read.timed_binding().as_ref(), Some(&accepted));
        assert_eq!(read.available_until, None);
        // Team membership grants discovery. The pinned initiator still
        // cannot claim the work or supply the answer under a staff profile.
        let initiator_auth = || CaseworkAuth::new(&initiator, "staff");
        let page = client
            .review_tasks(initiator_auth(), &ReviewStaffingQuery::default())
            .await
            .unwrap()
            .value;
        let open = page
            .items
            .iter()
            .find(|t| t.request_id == accepted.accepted.request_id)
            .unwrap();
        assert!(matches!(
            client
                .claim_review_task(initiator_auth(), open.task_id, open.revision, "own")
                .await,
            Err(CaseworkClientError::Problem { status: 403, .. })
        ));
        let held = claim(&client, &officer, &accepted).await;
        if office {
            assert_eq!(held.first_submitted_at, Some(accepted.created_at));
        } else {
            assert!(held.first_submitted_at.unwrap() < accepted.created_at - TimeDelta::days(59));
        }
        assert_eq!(held.queue, if office { "fire" } else { "permits" });
        assert!(client
            .decide_review_task(
                initiator_auth(),
                held.task_id,
                held.revision,
                "own-decision",
                &decision
            )
            .await
            .is_err());
        if expected == rejected {
            let bad = refusal(public.clone() + "a");
            assert!(client
                .decide_review_task(staff(), held.task_id, held.revision, "long", &bad)
                .await
                .is_err());
        }
        if expected == expired {
            wait_until(&db, accepted.due_at).await;
        }
        let reply = client
            .decide_review_task(staff(), held.task_id, held.revision, "decide", &decision)
            .await;
        if expected == expired {
            assert!(matches!(
                reply,
                Err(CaseworkClientError::Problem { status: 404, .. })
            ));
        } else {
            reply.unwrap();
            let refreshed = client
                .review_task(staff(), held.task_id)
                .await
                .unwrap()
                .value;
            let receipt = refreshed
                .decision_receipt
                .expect("deciding officer's receipt");
            assert_eq!(receipt.policy, accepted.accepted.policy);
            let own = client
                .own_review_decisions(staff(), &Default::default())
                .await
                .unwrap()
                .value;
            let matching = own
                .items
                .iter()
                .filter(|item| item.task_id == held.task_id)
                .collect::<Vec<_>>();
            assert_eq!(matching.len(), 1);
            assert_eq!(matching[0].request_id, accepted.accepted.request_id);
            assert_eq!(matching[0].decision_receipt, receipt);
        }
        let result = available(client.timed_review_result(auth(), &accepted).await.unwrap());
        result.check_for(&accepted).unwrap();
        assert_eq!(result.status, expected);
        assert_eq!(result.result, (expected == answered).then(facts));
        assert_eq!(
            result.public_reason,
            (expected == rejected).then(|| public.clone())
        );
        assert!(!serde_json::to_string(&result)
            .unwrap()
            .contains("Internal only"));
        assert_eq!(
            result,
            available(
                client
                    .settle_review_expiry(auth(), &accepted)
                    .await
                    .unwrap()
            )
        );
        let retained = client
            .review_acceptance(auth(), &accepted.accepted)
            .await
            .unwrap()
            .value;
        assert_eq!(retained.available_until, Some(result.available_until));
    }
    server.abort();
}

#[tokio::test]
async fn lookup_recovers_only_the_exact_recorded_submission_without_creating_or_settling_work() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (app, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let timed = submission(&idp, "lost-create", false, 259200);
    let digest = timed_submission_digest("registry", "events", &timed).unwrap();
    let lookup =
        |router: &axum::Router, token: String, profile: &str, key: &str, hash: &ContentDigest| {
            router.clone().oneshot(
                Request::builder()
                    .method("GET")
                    .uri(with_profile("/v1/review-submissions/acceptance", profile))
                    .header("authorization", format!("Bearer {token}"))
                    .header("idempotency-key", key)
                    .header("registry-review-submission-digest", hash.as_str())
                    .body(Body::empty())
                    .unwrap(),
            )
        };
    let read = |key: &str, hash: &ContentDigest| lookup(&app, token(&idp), "producer", key, hash);
    let invalid = read("bad key", &digest).await.unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(invalid.into_body(), 8192).await.unwrap();
    let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(problem["code"], "idempotency.key-invalid");
    assert_eq!(
        read("lost-create", &digest).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    let count = || async {
        let row = db
            .query_one(
                "SELECT
          (SELECT count(*) FROM casework_review_requests),
          (SELECT count(*) FROM casework_review_tasks),
          (SELECT count(*) FROM casework_idempotency),
          (SELECT count(*) FROM casework_review_results),
          (SELECT count(*) FROM casework_review_history),
          (SELECT count(*) FROM casework_review_submission_reservations)",
                &[],
            )
            .await
            .unwrap();
        std::array::from_fn::<i64, 6, _>(|i| row.get(i))
    };
    assert_eq!(count().await, [0; 6]);
    let response = post(
        &app,
        &idp,
        TIMED_REVIEW_REQUESTS_PATH,
        "lost-create",
        &serde_json::to_value(&timed).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    drop(response);
    let before = count().await;
    let response = read("lost-create", &digest).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 8192).await.unwrap();
    let receipt: ReviewAcceptance = serde_json::from_slice(&body).unwrap();
    receipt.check().unwrap();
    let accepted = receipt.timed_binding().unwrap();
    accepted.check_duration(259200).unwrap();
    assert_eq!(receipt.accepted.submission_digest, digest);
    assert_eq!(receipt.accepted.subject, timed.request.subject);
    assert!(!String::from_utf8_lossy(&body).contains("East Hall"));
    for response in [
        read("different", &digest).await.unwrap(),
        read("lost-create", &ContentDigest::for_bytes(b"different"))
            .await
            .unwrap(),
        lookup(
            &app,
            alternate_producer_token(&idp),
            "producer-alternate",
            "lost-create",
            &digest,
        )
        .await
        .unwrap(),
    ] {
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    assert!(
        lookup(&app, reviewer_token(&idp), "staff", "lost-create", &digest)
            .await
            .unwrap()
            .status()
            .is_client_error()
    );
    // A read only releases the receipt after both audit records are durable.
    for (lines, status) in [
        (0, StatusCode::SERVICE_UNAVAILABLE),
        (1, StatusCode::SERVICE_UNAVAILABLE),
        (2, StatusCode::OK),
    ] {
        let (audit, capture) = CaseworkAudit::capture();
        let audited = restart_with_project(
            &idp,
            &service.store().clone().with_audit(audit),
            project.clone(),
        );
        capture.refuse_after(lines);
        let res = lookup(&audited, token(&idp), "producer", "lost-create", &digest)
            .await
            .unwrap();
        assert_eq!(res.status(), status);
        assert_eq!(capture.entries().len(), lines);
        let evidence = serde_json::to_string(&capture.entries()).unwrap();
        assert!(!evidence.contains("lost-create"));
        assert!(!evidence.contains(digest.as_str()));
        if lines == 2 {
            assert_eq!(capture.entries()[1]["record"]["outcome"], "succeeded");
        } else {
            assert!(
                !String::from_utf8_lossy(&to_bytes(res.into_body(), 8192).await.unwrap())
                    .contains(digest.as_str())
            );
        }
    }
    for values in [vec![], vec!["bad"], vec![digest.as_str(), digest.as_str()]] {
        let mut req = Request::builder()
            .method("GET")
            .uri(with_profile(REVIEW_SUBMISSION_ACCEPTANCE_PATH, "producer"))
            .header("authorization", format!("Bearer {}", token(&idp)))
            .header("idempotency-key", "lost-create");
        for value in values {
            req = req.header(REVIEW_SUBMISSION_DIGEST_HEADER, value);
        }
        let res = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
    let (client, server) = native_review_client(app.clone()).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    assert_eq!(
        client
            .lookup_timed_review_acceptance(auth(), "lost-create", &timed, &digest)
            .await
            .unwrap()
            .value,
        receipt
    );
    assert!(client
        .lookup_review_acceptance(auth(), "lost-create", &timed.request, &digest)
        .await
        .is_err());
    let mut changed = timed.clone();
    changed.expires_after_seconds += 1;
    assert!(client
        .lookup_timed_review_acceptance(auth(), "lost-create", &changed, &digest)
        .await
        .is_err());
    changed = timed.clone();
    changed.request.requester_reference = "another-filing".into();
    assert!(client
        .lookup_timed_review_acceptance(auth(), "lost-create", &changed, &digest)
        .await
        .is_err());
    let mut revoked = project;
    revoked.trusted_producers[0].review_policies = vec!["fire_safety".into()];
    let other = restart_with_project(&idp, service.store(), revoked);
    assert_eq!(
        lookup(&other, token(&idp), "producer", "lost-create", &digest)
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(count().await, before);

    let reviewer = human_token(&idp, "reviewer", "staff");
    let held = claim(&client, &reviewer, &accepted).await;
    client
        .decide_review_task(
            CaseworkAuth::new(&reviewer, "staff"),
            held.task_id,
            held.revision,
            "decide",
            &approve(),
        )
        .await
        .unwrap();
    let terminal = client
        .lookup_timed_review_acceptance(auth(), "lost-create", &timed, &digest)
        .await
        .unwrap()
        .value;
    assert_eq!(terminal.timed_binding(), Some(accepted));
    assert_eq!(terminal.recovery_deadline, receipt.recovery_deadline);
    assert!(terminal.available_until.is_some());

    let original = submission(&idp, "lost-ordinary", true, 60).request;
    let ordinary_digest = submission_digest("registry", "events", &original).unwrap();
    let ordinary = client
        .create_or_recover_review_request(auth(), "lost-ordinary", &original, &ordinary_digest)
        .await
        .unwrap()
        .value;
    let before = count().await;
    let recovered = client
        .lookup_review_acceptance(auth(), "lost-ordinary", &original, &ordinary_digest)
        .await
        .unwrap()
        .value;
    assert_eq!(recovered.accepted, ordinary);
    assert!(recovered.due_at.is_none());
    // Limit recovery in this disposable schema only. No new acceptance may
    // be inferred once the original receipt has passed its deadline.
    assert_eq!(
        db.execute(
            "UPDATE casework_review_submission_reservations
        SET recovery_deadline=clock_timestamp() WHERE request_id=$1",
            &[&ordinary.request_id]
        )
        .await
        .unwrap(),
        1
    );
    assert_eq!(
        read("lost-ordinary", &ordinary_digest)
            .await
            .unwrap()
            .status(),
        StatusCode::GONE
    );
    assert_eq!(count().await, before);
    server.abort();
    idp.stop().await;
}

#[path = "submission_close_http.rs"]
mod submission_close_http;
#[path = "work_id_http.rs"]
mod work_id_http;
