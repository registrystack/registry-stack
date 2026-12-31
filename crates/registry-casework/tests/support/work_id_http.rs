// SPDX-License-Identifier: Apache-2.0
//! A distinct work ID does not change the subject, authorise a later
//! revision or close another round of this shared policy.
use super::*;

const WORK: &str = "/v1/review-submissions/work";

fn independent_request(idp: &MockIdp) -> ReviewCreateRequest {
    let mut request = submission(idp, "one-case", false, 3600).request;
    request.work = Some(ReviewWork {
        procedure: "service".into(),
        step: "inspect".into(),
        round: 1,
    });
    request
}

#[tokio::test]
async fn separate_work_ids_keep_the_same_filing_and_policy_while_legacy_work_remains_open() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
    let request = independent_request(&idp);
    let legacy = json!(request);
    let first = json!({"request":request,"workId":Uuid::new_v4()});
    let second = json!({"request":request,"workId":Uuid::new_v4()});
    let mut accepted: Vec<ReviewRequestAccepted> = Vec::new();
    for (path, key, body) in [
        (REVIEW_REQUESTS_PATH, "legacy", &legacy),
        (WORK, "first", &first),
        (WORK, "second", &second),
    ] {
        let response = post(&app, &idp, path, key, body).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let wire: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
        let value: ReviewRequestAccepted =
            serde_json::from_value(wire.get("accepted").cloned().unwrap_or(wire)).unwrap();
        assert_eq!(value.subject, request.subject);
        assert!(request.policy.matches(&value.policy));
        for other in &accepted {
            assert_ne!(other.submission_digest, value.submission_digest);
            assert_ne!(other.request_id, value.request_id);
        }
        accepted.push(value);
        assert_eq!(
            post(&app, &idp, path, key, body).await.status(),
            StatusCode::OK
        );
    }
    for bad in [
        json!({"request":request,"workId":Uuid::nil()}),
        json!({"request":request}),
        json!({"request":request,"workId":Uuid::new_v4(),"expiresAfterSeconds":null}),
    ] {
        assert!(post(&app, &idp, WORK, "invalid", &bad)
            .await
            .status()
            .is_client_error());
    }
    for (path, changed) in [
        ("/request/work/round", json!(2)),
        ("/request/subject/version", json!("2")),
        ("/request/subject/id", json!("other")),
        ("/request/policy", json!({"id":"street_event"})),
        ("/request/requesterReference", json!("rebound")),
        ("/workId", json!("visible-case")),
    ] {
        let mut bad = first.clone();
        *bad.pointer_mut(path).unwrap() = changed;
        assert!(
            post(&app, &idp, WORK, "another", &bad)
                .await
                .status()
                .is_client_error(),
            "{path}"
        );
    }
    let mut bypass = first.clone();
    bypass["workId"] = json!(Uuid::new_v4());
    bypass["request"]["work"]["round"] = json!(2);
    assert!(post(&app, &idp, WORK, "advance", &bypass)
        .await
        .status()
        .is_client_error());
    // A v1 successor may supersede only the original legacy request.
    let mut next = legacy.clone();
    next["work"]["round"] = json!(2);
    assert_eq!(
        post(&app, &idp, REVIEW_REQUESTS_PATH, "next", &next)
            .await
            .status(),
        StatusCode::CREATED
    );
    for (index, receipt) in accepted.iter().enumerate() {
        let row = db
            .query_one(
                "SELECT lifecycle,work_round FROM casework_review_requests WHERE request_id=$1",
                &[&receipt.request_id],
            )
            .await
            .unwrap();
        assert_eq!(
            row.get::<_, String>(0),
            if index == 0 {
                "superseded"
            } else {
                "reviewing"
            }
        );
        assert_eq!(row.get::<_, i64>(1), 1);
    }
}

fn independent_work(idp: &MockIdp, interval: Option<u32>) -> ReviewWorkSubmission {
    ReviewWorkSubmission {
        request: independent_request(idp),
        work_id: Uuid::new_v4(),
        expires_after_seconds: interval,
    }
}

#[tokio::test]
async fn verified_work_admission_lookup_and_close_bind_each_original_id_and_deadline() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (app, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let (client, server) = native_review_client(app.clone()).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let policy = client
        .work_review_policy(auth(), "street_event")
        .await
        .unwrap()
        .value;
    assert_eq!(
        policy,
        client
            .closable_review_policy(auth(), "street_event")
            .await
            .unwrap()
            .value
    );
    // A work ID alone does not certify owner-checked group evidence.
    assert!(matches!(
        client.group_review_policy(auth(), "street_event").await,
        Err(CaseworkClientError::Protocol { status: 200, .. })
    ));
    for (key, interval) in [("untimed", None), ("timed", Some(3600))] {
        let work = independent_work(&idp, interval);
        let digest = work_submission_digest("registry", "events", &work).unwrap();
        let admission = client
            .create_or_recover_review_work(auth(), key, &work, &digest)
            .await
            .unwrap()
            .value;
        assert_eq!(admission.accepted.submission_digest, digest);
        assert!(work.request.policy.matches(&policy.binding()));
        assert_eq!(admission.due_at.is_some(), interval.is_some());
        assert_eq!(
            admission,
            client
                .lookup_review_work_acceptance(auth(), key, &work, &digest)
                .await
                .unwrap()
                .value
        );
        let mut changed = work.clone();
        changed.work_id = Uuid::new_v4();
        assert_ne!(
            work_submission_digest("registry", "events", &changed).unwrap(),
            digest
        );
        assert!(client
            .lookup_review_work_acceptance(auth(), key, &changed, &digest)
            .await
            .is_err());
        assert!(client
            .close_review_work(auth(), "registry", key, &changed, &digest)
            .await
            .is_err());
        assert!(client
            .close_review_work(auth(), "other", key, &work, &digest)
            .await
            .is_err());
        assert!(client
            .lookup_review_acceptance(auth(), key, &work.request, &digest)
            .await
            .is_err());
        assert_eq!(
            post(&app, &idp, WORK, "alias", &json!(work)).await.status(),
            StatusCode::CONFLICT
        );
        let closure = client
            .close_review_work(auth(), "registry", key, &work, &digest)
            .await
            .unwrap()
            .value;
        let ReviewSubmissionClosure::Cancelled {
            acceptance, result, ..
        } = &closure
        else {
            panic!("expected cancellation")
        };
        assert_eq!(acceptance.accepted, admission.accepted);
        assert_eq!(result.submission_digest, digest);
        assert_eq!(acceptance.due_at, admission.due_at);
        let (restarted, other) =
            native_review_client(restart_with_project(&idp, service.store(), project.clone()))
                .await;
        assert_eq!(
            closure,
            restarted
                .close_review_work(auth(), "registry", key, &work, &digest)
                .await
                .unwrap()
                .value
        );
        assert_eq!(
            **acceptance,
            restarted
                .lookup_review_work_acceptance(auth(), key, &work, &digest)
                .await
                .unwrap()
                .value
        );
        other.abort();
        let fresh = independent_work(&idp, interval);
        let fresh_digest = work_submission_digest("registry", "events", &fresh).unwrap();
        let unused = format!("early-{key}");
        assert!(matches!(
            client
                .close_review_work(auth(), "registry", &unused, &fresh, &fresh_digest)
                .await
                .unwrap()
                .value,
            ReviewSubmissionClosure::Prevented { .. }
        ));
        assert_eq!(
            post(&app, &idp, WORK, &unused, &json!(fresh))
                .await
                .status(),
            StatusCode::CONFLICT
        );
    }
    assert_eq!(
        db.query_one("SELECT count(*) FROM casework_review_work_keys", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        2
    );
    server.abort();
}

fn refused<T>(answer: Result<T, CaseworkClientError>) -> u16 {
    match answer {
        Err(CaseworkClientError::Problem { status, .. }) => status,
        Err(other) => panic!("Casework did not answer: {other}"),
        Ok(_) => panic!("Casework accepted the request"),
    }
}

#[tokio::test]
async fn an_erased_receipt_never_lets_a_second_send_open_a_second_case() {
    let idp = MockIdp::start().await;
    let (app, service, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
    let (client, server) = native_review_client(app).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let work = independent_work(&idp, None);
    let digest = work_submission_digest("registry", "events", &work).unwrap();
    let send = || client.create_or_recover_review_work(auth(), "erased", &work, &digest);
    let first = send().await.unwrap().value.accepted;
    client
        .cancel_review_request(
            auth(),
            &first,
            "stop",
            &ReviewCancelRequest {
                subject: work.request.subject.clone(),
                reason: "withdraw".into(),
            },
        )
        .await
        .unwrap();
    // Casework erases the result first and keeps who sent what. Then it erases
    // the request itself, with its receipt and its evidence.
    let results = db
        .execute(
            "UPDATE casework_review_results SET available_until=now() WHERE request_id=$1",
            &[&first.request_id],
        )
        .await
        .unwrap();
    assert_eq!(results, 1);
    for (statements, status, deleted, kept) in [
        (
            [
                "UPDATE casework_review_requests SET result_available_until=now()
                     WHERE request_id=$1",
            ]
            .as_slice(),
            410,
            0,
            1,
        ),
        (
            [
                "UPDATE casework_review_terminal_events SET retained_until=now()
                     WHERE request_id=$1",
                "UPDATE casework_review_completion_outbox SET retained_until=now()
                     WHERE request_id=$1",
                "UPDATE casework_review_accountability SET retained_until=now()
                     WHERE request_id=$1",
                "UPDATE casework_review_requests SET accountability_retained_until=now()
                     WHERE request_id=$1",
            ]
            .as_slice(),
            409,
            1,
            0,
        ),
    ] {
        for statement in statements {
            db.execute(*statement, &[&first.request_id]).await.unwrap();
        }
        // The worker counts deleted requests. A result can expire while its request remains.
        assert_eq!(service.erase_expired_reviews().await.unwrap(), deleted);
        let found = client
            .lookup_review_work_acceptance(auth(), "erased", &work, &digest)
            .await;
        assert_eq!(refused(found), 404);
        assert_eq!(refused(send().await), status);
        let counts = db
            .query_one(
                "SELECT (SELECT count(*) FROM casework_review_requests),
                    (SELECT count(*) FROM casework_review_tasks),
                    (SELECT count(*) FROM casework_review_results),
                    (SELECT count(*) FROM casework_review_requests WHERE result_erased_at IS NOT NULL)",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            (counts.get::<_, i64>(0), counts.get::<_, i64>(1)),
            (kept, 0)
        );
        assert_eq!(counts.get::<_, i64>(2), 0);
        assert_eq!(counts.get::<_, i64>(3), kept);
    }
    server.abort();
}

#[tokio::test]
async fn a_missing_receipt_never_lets_a_second_send_open_a_second_case() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (app, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    let (client, server) = native_review_client(app).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let absent = |error: CaseworkClientError| {
        matches!(
            error,
            CaseworkClientError::Problem {
                status: 404,
                code: registry_casework_client::CaseworkProblemCode::RequestNotFound,
                ..
            }
        )
    };
    let work = independent_work(&idp, None);
    let digest = work_submission_digest("registry", "events", &work).unwrap();
    assert!(absent(
        client
            .lookup_review_work_acceptance(auth(), "late", &work, &digest)
            .await
            .unwrap_err()
    ));
    // The first request arrives late, beside its repeat.
    let (first, repeat) = tokio::join!(
        client.create_or_recover_review_work(auth(), "late", &work, &digest),
        client.create_or_recover_review_work(auth(), "late", &work, &digest),
    );
    assert_eq!(first.unwrap().value, repeat.unwrap().value);

    // A change of access hides the receipt. The repeat is refused, so it
    // cannot stand for a second case.
    let mut moved = project.clone();
    let [registry, alternate, ..] = moved.trusted_producers.as_mut_slice() else {
        panic!("the project has two producers")
    };
    std::mem::swap(&mut registry.profile, &mut alternate.profile);
    let mut narrowed = project.clone();
    narrowed.trusted_producers[0].review_policies = vec!["fire_safety".into()];
    let mut elsewhere = project.clone();
    elsewhere.trusted_producers[0].source_namespaces = vec!["other".into()];
    for (site, token, profile, status) in [
        // The same producer has another access profile.
        (
            moved,
            alternate_producer_token(&idp),
            "producer-alternate",
            409,
        ),
        // The caller stands for another producer.
        (
            project,
            alternate_producer_token(&idp),
            "producer-alternate",
            409,
        ),
        (narrowed, token(&idp), "producer", 403),
        (elsewhere, token(&idp), "producer", 403),
    ] {
        let (changed, other) =
            native_review_client(restart_with_project(&idp, service.store(), site)).await;
        let token = BearerToken::new(token).unwrap();
        let auth = || CaseworkAuth::new(&token, profile);
        assert!(absent(
            changed
                .lookup_review_work_acceptance(auth(), "late", &work, &digest)
                .await
                .unwrap_err()
        ));
        assert_eq!(
            refused(
                changed
                    .create_or_recover_review_work(auth(), "late", &work, &digest)
                    .await
            ),
            status
        );
        other.abort();
    }

    // The repeat of a withdrawn request names the same, settled case.
    client
        .close_review_work(auth(), "registry", "late", &work, &digest)
        .await
        .unwrap();
    let found = client
        .lookup_review_work_acceptance(auth(), "late", &work, &digest)
        .await
        .unwrap();
    let again = client
        .create_or_recover_review_work(auth(), "late", &work, &digest)
        .await
        .unwrap();
    assert_eq!(again.value.accepted, found.value.accepted);

    // A key that was closed before its request arrived stays closed.
    let stopped = independent_work(&idp, None);
    let digest = work_submission_digest("registry", "events", &stopped).unwrap();
    assert!(matches!(
        client
            .close_review_work(auth(), "registry", "stopped", &stopped, &digest)
            .await
            .unwrap()
            .value,
        ReviewSubmissionClosure::Prevented { .. }
    ));
    assert!(absent(
        client
            .lookup_review_work_acceptance(auth(), "stopped", &stopped, &digest)
            .await
            .unwrap_err()
    ));
    assert!(matches!(
        client
            .create_or_recover_review_work(auth(), "stopped", &stopped, &digest)
            .await,
        Err(CaseworkClientError::Problem { status: 409, .. })
    ));
    let counts = db
        .query_one(
            "SELECT (SELECT count(*) FROM casework_review_requests),
                (SELECT count(*) FROM casework_review_tasks)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!((counts.get::<_, i64>(0), counts.get::<_, i64>(1)), (1, 1));
    server.abort();
}

#[tokio::test]
async fn erased_work_refuses_rebinding_and_never_becomes_a_prevention() {
    let idp = MockIdp::start().await;
    let (app, service, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
    let (client, server) = native_review_client(app.clone()).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    for key in ["cancelled-by-close", "cancelled-by-id"] {
        let work = independent_work(&idp, None);
        let digest = work_submission_digest("registry", "events", &work).unwrap();
        let admission = client
            .create_or_recover_review_work(auth(), key, &work, &digest)
            .await
            .unwrap()
            .value;
        if key == "cancelled-by-close" {
            client
                .close_review_work(auth(), "registry", key, &work, &digest)
                .await
                .unwrap();
        } else {
            client
                .cancel_review_request(
                    auth(),
                    &admission.accepted,
                    "legacy-cancel",
                    &ReviewCancelRequest {
                        subject: work.request.subject.clone(),
                        reason: "withdraw".into(),
                    },
                )
                .await
                .unwrap();
        }
        // Advance all linked retention clocks together in this disposable
        // schema. Let the real worker erase the evidence and delivery rows.
        for statement in [
            "UPDATE casework_review_results SET available_until=now() WHERE request_id=$1",
            "UPDATE casework_review_terminal_events SET retained_until=now() WHERE request_id=$1",
            "UPDATE casework_review_completion_outbox SET retained_until=now() WHERE request_id=$1",
            "UPDATE casework_review_accountability SET retained_until=now() WHERE request_id=$1",
            "UPDATE casework_review_requests SET result_available_until=now(),
                 accountability_retained_until=now() WHERE request_id=$1",
        ] {
            db.execute(statement, &[&admission.accepted.request_id])
                .await
                .unwrap();
        }
        assert_eq!(service.erase_expired_reviews().await.unwrap(), 1);
        assert!(matches!(
            client
                .close_review_work(auth(), "registry", key, &work, &digest)
                .await,
            Err(CaseworkClientError::Problem { status: 410, .. })
        ));
        for reuse in [key, "reuse"] {
            assert_eq!(
                post(&app, &idp, WORK, reuse, &json!(work)).await.status(),
                StatusCode::CONFLICT
            );
        }
        assert_eq!(
            post(&app, &idp, REVIEW_REQUESTS_PATH, key, &json!(work.request))
                .await
                .status(),
            StatusCode::CONFLICT
        );
    }
    let counts=db.query_one("SELECT (SELECT count(*) FROM casework_review_requests),
       (SELECT count(*) FROM casework_review_work_keys),
       (SELECT count(*) FROM casework_review_submission_closures WHERE request_id IS NULL AND disposition='cancelled')",&[]).await.unwrap();
    assert_eq!(
        (
            counts.get::<_, i64>(0),
            counts.get::<_, i64>(1),
            counts.get::<_, i64>(2)
        ),
        (0, 2, 1)
    );
    server.abort();
}

#[tokio::test]
async fn upgrading_live_legacy_work_preserves_its_original_key_and_open_task() {
    let idp = MockIdp::start().await;
    let project = policies(&idp.issuer());
    let (split, db) = review_http_database(&idp).await;
    let store = split.runtime_store().with_audit(CaseworkAudit::capture().0);
    let app = restart_with_project(&idp, &store, project.clone());
    let request = independent_request(&idp);
    let digest = submission_digest("registry", "events", &request).unwrap();
    let response = post(&app, &idp, REVIEW_REQUESTS_PATH, "legacy", &json!(request)).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let accepted: ReviewRequestAccepted =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    let original_task = db
        .query_one(
            "SELECT task_id FROM casework_review_tasks WHERE request_id=$1",
            &[&accepted.request_id],
        )
        .await
        .unwrap()
        .get::<_, Uuid>(0);
    // Rebuild the 0212 shape in this test's schema, preserving a live v1
    // request, then apply every pending migration as one upgrade.
    db.batch_execute(
        "BEGIN;
         ALTER TABLE casework_review_requests DROP COLUMN answer_current;
         ALTER TABLE casework_review_submission_reservations DROP COLUMN formal_return;
         ALTER TABLE casework_review_requests DROP COLUMN return_binding, DROP COLUMN return_inputs, DROP COLUMN return_replaces;
         DROP TABLE casework_task_hook_events;
         DROP TABLE registry_webhook_delivery_state,registry_webhook_deliveries,registry_outbox CASCADE;
         DROP TABLE casework_review_group_work;
         ALTER TABLE casework_review_requests DROP COLUMN group_binding;
         DROP TABLE casework_review_submission_closures;
         DROP TABLE casework_review_work_keys;
         DROP INDEX casework_review_create_receipt_key;
         ALTER TABLE casework_review_requests DROP COLUMN work_id;
         ALTER TABLE casework_review_submission_reservations DROP COLUMN work_id;
         CREATE UNIQUE INDEX casework_review_request_subject_idx ON casework_review_requests (
             producer_id,source_namespace,subject_source,subject_type,subject_id,subject_version,
             policy_id,work_procedure,work_step,work_round);
         ALTER TABLE casework_review_submission_reservations ADD PRIMARY KEY (
             producer_id,source_namespace,subject_source,subject_type,subject_id,subject_version,
             policy_id,work_procedure,work_step,work_round);
         DELETE FROM casework_schema_migrations WHERE version > 212;
         COMMIT;"
    )
    .await
    .unwrap();
    // The operator applies the pending migrations and reissues grants on the
    // recreated tables. The HTTP service keeps the restricted runtime login.
    split
        .migration_store()
        .with_audit(CaseworkAudit::capture().0)
        .apply_activation(
            &split.logins.runtime_role,
            &registry_casework::ActivationCandidate {
                posture: Posture::Production,
                database_id: "casework-split-database",
                package_digest:
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                project: &project,
                providers: &[],
                completion_destinations: &["registry-completion".to_owned()],
                document_store: false,
            },
            &registry_casework::ApplyRequest::default(),
        )
        .await
        .expect("upgrade the live request and restore the runtime grants");
    let app = restart_with_project(&idp, &store, project);
    let (client, server) = native_review_client(app).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let recovered = client
        .create_or_recover_review_request(auth(), "legacy", &request, &digest)
        .await
        .unwrap()
        .value;
    assert_eq!(accepted, recovered);
    let independent = ReviewWorkSubmission {
        request: request.clone(),
        work_id: Uuid::new_v4(),
        expires_after_seconds: None,
    };
    let distinct = work_submission_digest("registry", "events", &independent).unwrap();
    let sibling = client
        .create_or_recover_review_work(auth(), "new", &independent, &distinct)
        .await
        .unwrap()
        .value;
    assert_ne!(sibling.accepted.request_id, accepted.request_id);
    assert_eq!(
        db.query_one(
            "SELECT task_id FROM casework_review_tasks WHERE request_id=$1 AND state='open'",
            &[&accepted.request_id]
        )
        .await
        .unwrap()
        .get::<_, Uuid>(0),
        original_task
    );
    assert!(matches!(
        client
            .close_review_submission(auth(), "registry", "legacy", &request, &digest)
            .await
            .unwrap()
            .value,
        ReviewSubmissionClosure::Cancelled { .. }
    ));
    assert!(client
        .lookup_review_work_acceptance(auth(), "new", &independent, &distinct)
        .await
        .unwrap()
        .value
        .available_until
        .is_none());
    server.abort();
}

#[tokio::test]
async fn independent_work_cannot_supply_or_consume_a_legacy_answer_or_start_a_correction() {
    let idp = MockIdp::start().await;
    let mut project = policies(&idp.issuer());
    let fire = project.compile_policy("fire_safety").unwrap().binding();
    let approval = project
        .review_policies
        .iter_mut()
        .find(|p| p.id == "street_event")
        .unwrap();
    approval.required_answers = serde_json::from_value(json!({"fire_safety":{
        "version":fire.version,"digest":fire.digest,"outcome":"found","expiresAfterSeconds":[3600]
    }}))
    .unwrap();
    approval.display_schema = json!({"type":"object","additionalProperties":false,
       "required":["venue","day","access","capacity","conditions"],
       "properties":{"venue":{"type":"string","maxLength":80},"day":{"type":"string","format":"date"},
          "access":{"type":"string","enum":["clear","blocked"]},
          "capacity":{"type":"integer","minimum":0,"maximum":10000},
          "conditions":{"type":"string","maxLength":200}}});
    let approval = project.compile_policy("street_event").unwrap().binding();
    let (app, _, _, _, _, _, _) = app_with_project(&idp, project).await;
    let (client, server) = native_review_client(app.clone()).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let staff = human_token(&idp, "reviewer", "staff");
    client
        .work_review_policy(auth(), "fire_safety")
        .await
        .unwrap();
    client
        .closable_review_policy(auth(), "street_event")
        .await
        .unwrap();
    assert_eq!(
        client
            .work_review_policy(auth(), "street_event")
            .await
            .unwrap()
            .value
            .binding(),
        approval
    );
    let mut question = submission(&idp, "fire", true, 3600);
    question.request.work = Some(ReviewWork {
        procedure: "service".into(),
        step: "inspect".into(),
        round: 1,
    });
    let work = ReviewWorkSubmission {
        request: question.request.clone(),
        work_id: Uuid::new_v4(),
        expires_after_seconds: Some(3600),
    };
    let digest = work_submission_digest("registry", "events", &work).unwrap();
    let legacy = admit(&client, &producer, &question).await;
    let independent = client
        .create_or_recover_review_work(auth(), "independent", &work, &digest)
        .await
        .unwrap()
        .value
        .timed_binding()
        .unwrap();
    for (binding, success) in [(independent, false), (legacy, true)] {
        let held = claim(&client, &staff, &binding).await;
        client
            .decide_review_task(
                CaseworkAuth::new(&staff, "staff"),
                held.task_id,
                held.revision,
                "answer",
                &answer("found", Some(facts())),
            )
            .await
            .unwrap();
        let decision = available(client.timed_review_result(auth(), &binding).await.unwrap());
        assert_eq!(decision.status, ReviewResultStatus::Answered);
        let mut sign = question.request.clone();
        sign.policy = approval.clone().into();
        sign.work.as_mut().unwrap().step = "approve".into();
        sign.context = ReviewContext::Submitted {
            snapshot: json!({"display":{
            "venue":"East Hall","day":"2027-05-04","access":"clear","capacity":240,
            "conditions":"Keep that exit clear"},"answers":{"fire_safety":{
            "requestId":decision.request_id,"resultId":decision.result_id,"submissionDigest":decision.submission_digest}}}),
        };
        let call = post(&app, &idp, REVIEW_REQUESTS_PATH, "decision", &json!(sign)).await;
        if success {
            assert_eq!(call.status(), StatusCode::CREATED);
        } else {
            assert_eq!(call.status(), StatusCode::BAD_REQUEST);
        }
        let submission = ReviewWorkSubmission {
            request: sign,
            work_id: Uuid::new_v4(),
            expires_after_seconds: None,
        };
        let digest = work_submission_digest("registry", "events", &submission).unwrap();
        if success {
            let mixed = client
                .create_or_recover_review_work(auth(), "mixed", &submission, &digest)
                .await;
            assert_eq!(refused(mixed), 400);
        } else {
            let send =
                || client.create_or_recover_review_work(auth(), "sign", &submission, &digest);
            let accepted = send().await.unwrap().value;
            assert_eq!(accepted.accepted.submission_digest, digest);
            assert_eq!(send().await.unwrap().value, accepted);
            assert_eq!(
                client
                    .lookup_review_work_acceptance(auth(), "sign", &submission, &digest)
                    .await
                    .unwrap()
                    .value,
                accepted
            );
            assert_eq!(
                refused(
                    client
                        .create_or_recover_review_work(auth(), "alias", &submission, &digest)
                        .await
                ),
                409
            );
            let mut fresh = work.clone();
            fresh.work_id = Uuid::new_v4();
            let fresh_digest = work_submission_digest("registry", "events", &fresh).unwrap();
            client
                .create_or_recover_review_work(auth(), "again", &fresh, &fresh_digest)
                .await
                .unwrap();
            let mut stale = submission.clone();
            stale.work_id = Uuid::new_v4();
            let stale_digest = work_submission_digest("registry", "events", &stale).unwrap();
            assert_eq!(
                refused(
                    client
                        .create_or_recover_review_work(auth(), "stale", &stale, &stale_digest)
                        .await
                ),
                400
            );
            assert_eq!(send().await.unwrap().value, accepted);
        }
    }
    server.abort();
    let mut corrections = policies(&idp.issuer());
    corrections
        .review_policies
        .iter_mut()
        .find(|p| p.id == "fire_safety")
        .unwrap()
        .display_schema["x-registry-office"] =
        json!({"procedure":"service","step":"inspect","corrections":true});
    question.request.policy = corrections
        .compile_policy("fire_safety")
        .unwrap()
        .binding()
        .into();
    let (app, _, _, _, _, _, _) = app_with_project(&idp, corrections).await;
    let (client, server) = native_review_client(app.clone()).await;
    assert!(client
        .work_review_policy(auth(), "fire_safety")
        .await
        .is_err());
    assert_eq!(
        post(
            &app,
            &idp,
            WORK,
            "correction",
            &json!({"request":question.request,"workId":Uuid::new_v4()})
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post(
            &app,
            &idp,
            TIMED_REVIEW_REQUESTS_PATH,
            "v1-correction",
            &json!(question)
        )
        .await
        .status(),
        StatusCode::CREATED
    );
    server.abort();
}

#[tokio::test]
async fn racing_work_keys_cannot_share_or_rebind_one_id() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
    let original = independent_work(&idp, Some(300));
    let mut other = independent_work(&idp, None);
    other.work_id = original.work_id;
    assert_ne!(other.request.subject.id, original.request.subject.id);
    let first = json!(original);
    let second = json!(other);
    let (a, b) = tokio::join!(
        post(&app, &idp, WORK, "A", &first),
        post(&app, &idp, WORK, "B", &second)
    );
    let (key, body) = match (a.status(), b.status()) {
        (StatusCode::CREATED, StatusCode::CONFLICT) => ("A", &first),
        (StatusCode::CONFLICT, StatusCode::CREATED) => ("B", &second),
        pair => panic!("only one distinct admission may win, got {pair:?}"),
    };
    let (a, b) = tokio::join!(
        post(&app, &idp, WORK, key, body),
        post(&app, &idp, WORK, key, body)
    );
    assert_eq!((a.status(), b.status()), (StatusCode::OK, StatusCode::OK));
    assert_eq!(
        to_bytes(a.into_body(), 8192).await.unwrap(),
        to_bytes(b.into_body(), 8192).await.unwrap()
    );
    let counts = db
        .query_one(
            "SELECT (SELECT count(*) FROM casework_review_requests),
       (SELECT count(*) FROM casework_review_work_keys),
       (SELECT count(*) FROM casework_review_tasks WHERE state='open')",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        (
            counts.get::<_, i64>(0),
            counts.get::<_, i64>(1),
            counts.get::<_, i64>(2)
        ),
        (1, 1, 1)
    );
}

fn with_digest(idp: &MockIdp, key: &str, body: &Value, digest: &ContentDigest) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(with_profile(WORK, "producer"))
        .header("authorization", format!("Bearer {}", token(idp)))
        .header(CONTENT_TYPE, "application/json")
        .header("idempotency-key", key)
        .header("registry-review-submission-digest", digest.as_str())
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn post(
    app: &axum::Router,
    idp: &MockIdp,
    path: &str,
    key: &str,
    body: &Value,
) -> axum::response::Response {
    if path != WORK {
        return super::post(app, idp, path, key, body).await;
    }
    let digest = serde_json::from_value::<ReviewWorkSubmission>(body.clone())
        .ok()
        .and_then(|work| work_submission_digest("registry", "events", &work).ok())
        .unwrap_or_else(|| ContentDigest::for_bytes(b"invalid request"));
    app.clone()
        .oneshot(with_digest(idp, key, body, &digest))
        .await
        .unwrap()
}

#[tokio::test]
async fn work_admission_rejects_missing_ambiguous_or_mismatched_digest_before_creating_a_task() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, db) = app_with_project(&idp, policies(&idp.issuer())).await;
    let work = independent_work(&idp, Some(300));
    let right = work_submission_digest("registry", "events", &work).unwrap();
    let mut changed = work.clone();
    changed.work_id = Uuid::new_v4();
    let wrong = work_submission_digest("registry", "events", &changed).unwrap();
    let body = json!(work);
    let mut duplicate = with_digest(&idp, "unbound", &body, &right);
    duplicate.headers_mut().append(
        "registry-review-submission-digest",
        wrong.as_str().parse().unwrap(),
    );
    assert_eq!(
        super::post(&app, &idp, WORK, "unbound", &body)
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone().oneshot(duplicate).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(with_digest(&idp, "unbound", &body, &wrong))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    let (client, server) = native_review_client(app.clone()).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    assert!(client
        .create_or_recover_review_work(
            CaseworkAuth::new(&producer, "producer"),
            "unbound",
            &work,
            &wrong
        )
        .await
        .is_err());
    let row=db.query_one("SELECT (SELECT count(*) FROM casework_review_requests), (SELECT count(*) FROM casework_review_work_keys), (SELECT count(*) FROM casework_review_tasks)",&[]).await.unwrap();
    assert_eq!(
        (
            row.get::<_, i64>(0),
            row.get::<_, i64>(1),
            row.get::<_, i64>(2)
        ),
        (0, 0, 0)
    );
    assert_eq!(
        post(&app, &idp, WORK, "unbound", &body).await.status(),
        StatusCode::CREATED
    );
    server.abort();
}

#[tokio::test]
async fn independent_work_and_named_legacy_work_share_the_exact_subject_digest() {
    let idp = MockIdp::start().await;
    for independent_first in [true, false] {
        let (app, _, _, _, _, _, _) = app_with_project(&idp, policies(&idp.issuer())).await;
        let original = independent_work(&idp, None);
        let mut changed = original.request.clone();
        changed.subject.digest = ContentDigest::for_bytes(b"substitution");
        let body = json!(original);
        let legacy = json!(changed);
        let (first, second) = if independent_first {
            ((WORK, &body), (REVIEW_REQUESTS_PATH, &legacy))
        } else {
            ((REVIEW_REQUESTS_PATH, &legacy), (WORK, &body))
        };
        assert_eq!(
            post(&app, &idp, first.0, "first", first.1).await.status(),
            StatusCode::CREATED
        );
        assert_eq!(
            post(&app, &idp, second.0, "second", second.1)
                .await
                .status(),
            StatusCode::CONFLICT
        );
        let independent = ReviewWorkSubmission {
            work_id: Uuid::new_v4(),
            request: if independent_first {
                changed
            } else {
                original.request
            },
            expires_after_seconds: None,
        };
        assert_eq!(
            post(&app, &idp, WORK, "fresh-id", &json!(independent))
                .await
                .status(),
            StatusCode::CONFLICT
        );
    }
}

#[path = "group_http.rs"]
mod group_http;

#[path = "formal_return_http.rs"]
mod formal_return_http;
