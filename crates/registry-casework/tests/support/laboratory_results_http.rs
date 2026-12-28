// SPDX-License-Identifier: Apache-2.0
//! Two samples from one lot, reviewed under the shipped laboratory policy.
use super::*;
use registry_casework_client::{
    CaseworkProblemCode, CaseworkProtocolFailure, ReviewResultResponse,
};
use registry_platform_canonical_json::canonicalize_json;

fn visit(policy: &PolicyBinding, lot: &str, sampling_visit: &str) -> ReviewCreateRequest {
    let snapshot = json!({"lot": lot, "samplingVisit": sampling_visit});
    ReviewCreateRequest {
        policy: policy.clone().into(),
        subject: SubjectBinding {
            source: "seed-certification".into(),
            subject_type: "sampling-visit".into(),
            // The producer gives each visit its own opaque record ID.
            id: Uuid::new_v4().to_string(),
            version: "1".into(),
            digest: ContentDigest::for_bytes(&canonicalize_json(&snapshot).unwrap()),
        },
        requester_reference: Uuid::new_v4().to_string(),
        title: None,
        first_submitted_at: None,
        initiator: None,
        work: None,
        changed_inputs: None,
        compared_submission_digest: None,
        context: ReviewContext::Submitted { snapshot },
        result_constraints: None,
    }
}

async fn laboratory(
    idp: &MockIdp,
    project: &CaseworkProject,
) -> (
    CaseworkClient,
    tokio::task::JoinHandle<()>,
    BearerToken,
    BearerToken,
) {
    // Use the local test keys for the issuer pinned by the example.
    let producer = &project.trusted_producers[0];
    let (_, service, ..) = app_with_project(idp, project.clone()).await;
    let mut issuer = issuer_verifier("laboratory", idp, false);
    issuer.verifier = oidc_verifier_config(producer.issuer.clone(), vec![AUDIENCE.into()])
        .with_allowed_clients(vec![producer.subject.clone(), "laboratory".into()]);
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service,
        authenticator: Arc::new(CaseworkAuthenticator::new(project, vec![issuer]).unwrap()),
        project: Arc::new(project.clone()),
    })
    .layer(axum::middleware::map_response(
        |mut response: axum::response::Response| async move {
            // Lose the acceptance body after Casework has committed the new review.
            if response.status() == StatusCode::CREATED
                && response.headers().contains_key(REVIEW_PRODUCER_HEADER)
            {
                response.headers_mut().remove(http::header::CONTENT_LENGTH);
                *response.body_mut() = Body::empty();
            }
            response
        },
    ));
    let (client, server) = native_review_client(app).await;
    let token = |client_id: &str, subject: &str, kind: &str, scope: &str| {
        BearerToken::new(idp.mint_token(json!({
            "iss": producer.issuer, "aud": AUDIENCE, "azp": client_id, "sub": subject,
            "registry_actor_kind": kind, "scope": scope,
        })))
        .unwrap()
    };
    let subject = &producer.subject;
    let requester = token(subject, subject, "service", "casework:request");
    let admin = token("laboratory", "administrator", "human", "casework:admin");
    let technician = token("laboratory", "technician", "human", "casework:staff");
    client
        .bootstrap_directory(
            CaseworkAuth::new(&admin, "administrator"),
            0,
            "staff-laboratory",
            &BootstrapDirectoryRequest {
                team_id: "analysts".into(),
                queue_id: "laboratory".into(),
                staff: vec![IssuerPrincipal {
                    issuer: producer.issuer.clone(),
                    subject: "technician".into(),
                }],
                supervisors: vec![],
            },
        )
        .await
        .unwrap();
    (client, server, requester, technician)
}

#[track_caller]
fn assert_body_error(error: CaseworkClientError, expected: u16) {
    let CaseworkClientError::Protocol {
        status, failure, ..
    } = error
    else {
        panic!("expected an unusable HTTP {expected} body, got {error:?}");
    };
    assert_eq!(status, expected);
    assert_eq!(failure, CaseworkProtocolFailure::Body);
}

#[track_caller]
fn assert_invalid(error: CaseworkClientError, path: &str, reason: ReviewValidationReason) {
    let CaseworkClientError::Problem {
        status: 400,
        code: CaseworkProblemCode::RequestInvalid,
        validation: Some(ref validation),
        ..
    } = error
    else {
        panic!("expected a validation problem for {path}, got {error:?}");
    };
    assert_eq!(validation.path, path);
    assert_eq!(validation.reason, reason);
}

async fn answer(
    client: &CaseworkClient,
    technician: &BearerToken,
    task: &ReviewTask,
    request: &ReviewCreateRequest,
    outcome: &str,
    result: Option<Value>,
    public_reason: Option<&str>,
) {
    let staff = || CaseworkAuth::new(technician, "laboratory-staff");
    let view = client
        .review_task_context(staff(), task.task_id)
        .await
        .unwrap()
        .value;
    let ReviewTaskContextData::Submitted { snapshot } = view.context else {
        panic!("expected the submitted sample");
    };
    assert_eq!(request.context, ReviewContext::Submitted { snapshot });
    assert_eq!(view.subject, request.subject);
    assert_eq!(view.request_id, task.request_id);

    let held = client
        .claim_review_task(staff(), task.task_id, task.revision, "claim")
        .await
        .unwrap()
        .value;
    let decide = async |key: &str, result: Option<Value>, public_reason: Option<&str>| {
        let request = ReviewTaskDecisionRequest {
            decision: DecisionKind::Answer {
                outcome: outcome.into(),
                reason: None,
                public_reason: public_reason.map(str::to_owned),
                result,
            },
        };
        client
            .decide_review_task(staff(), held.task_id, held.revision, key, &request)
            .await
    };

    let missing = decide("missing", None, None).await.unwrap_err();
    if let Some(report) = &result {
        assert_invalid(missing, "$.result", ReviewValidationReason::ResultRequired);
        for (key, value) in [
            ("quoted", json!(report["moisturePercent"].to_string())),
            ("below", json!(-0.001)),
            ("above", json!(100.001)),
        ] {
            let mut bad = report.clone();
            bad["moisturePercent"] = value;
            assert_invalid(
                decide(key, Some(bad), None).await.unwrap_err(),
                "$.result/moisturePercent",
                ReviewValidationReason::SchemaMismatch,
            );
        }
    } else {
        assert_invalid(
            missing,
            "$.publicReason",
            ReviewValidationReason::PublicReasonRequired,
        );
    }
    // A refusal leaves this same holding and revision usable.
    decide("answer", result, public_reason).await.unwrap();
}

#[tokio::test]
async fn two_sampling_visits_on_one_lot_keep_their_own_answers() {
    let idp = MockIdp::start().await;
    let project = CaseworkProject::from_slice(include_bytes!(
        "../../../../products/casework/examples/laboratory-results/casework.yaml"
    ))
    .unwrap();
    let producer = &project.trusted_producers[0];
    let (client, server, requester, technician) = laboratory(&idp, &project).await;
    let auth = || CaseworkAuth::new(&requester, &producer.profile);
    let policy = client
        .review_policy(auth(), "seed-tests")
        .await
        .unwrap()
        .value
        .binding();
    assert_eq!(
        policy,
        project.compile_policy("seed-tests").unwrap().binding()
    );

    let digest =
        |r: &ReviewCreateRequest| submission_digest(&producer.id, &r.subject.source, r).unwrap();
    let create = async |key: &str, request: &ReviewCreateRequest| {
        client
            .create_or_recover_review_request(auth(), key, request, &digest(request))
            .await
    };
    let submit = async |request: &ReviewCreateRequest| {
        let key = &request.requester_reference;
        let digest = digest(request);
        let lost = create(key, request).await.unwrap_err();
        assert!(lost.is_outcome_unknown());
        assert_body_error(lost, 201);
        let accepted = client
            .lookup_review_acceptance(auth(), key, request, &digest)
            .await
            .unwrap()
            .value
            .accepted;
        assert_eq!(create(key, request).await.unwrap().value, accepted);
        assert_eq!(accepted.subject, request.subject);
        assert_eq!(accepted.policy, policy);
        assert_eq!(accepted.submission_digest, digest);
        accepted
    };

    for moisture in [json!(11.375), json!(0), json!(100)] {
        let lot = Uuid::new_v4().to_string();
        let initial = visit(&policy, &lot, "initial");
        let retest = visit(&policy, &lot, "follow-up");
        let first = submit(&initial).await;
        let second = submit(&retest).await;
        assert_ne!(first.request_id, second.request_id);
        assert_ne!(first.subject.id, second.subject.id);
        assert_ne!(first.subject.digest, second.subject.digest);
        assert_ne!(first.submission_digest, second.submission_digest);

        // A new display and key cannot start a second review of the same subject version.
        let mut collision = retest.clone();
        collision.subject.id.clone_from(&first.subject.id);
        let key = Uuid::new_v4().to_string();
        let error = create(&key, &collision).await.unwrap_err();
        assert!(
            matches!(
                error,
                CaseworkClientError::Problem {
                    status: 409,
                    code: CaseworkProblemCode::ReviewSubmissionConflict,
                    ..
                }
            ),
            "{error:?}"
        );

        let staff = CaseworkAuth::new(&technician, "laboratory-staff");
        let tasks = client
            .review_tasks(staff, &ReviewStaffingQuery::default())
            .await
            .unwrap()
            .value
            .items;
        assert_eq!(tasks.len(), 2);
        let report = json!({
            "cleaning": "passed", "germination": "failed", "moisturePercent": moisture,
            "testedOn": "2026-07-14", "reportNumber": Uuid::new_v4().to_string(),
        });
        let reason = Some("Insufficient sample.");
        for (request, accepted, outcome, values, public) in [
            (&initial, &first, "could-not-test", None, reason),
            (&retest, &second, "tested", Some(report), None),
        ] {
            let task = tasks
                .iter()
                .find(|t| t.request_id == accepted.request_id)
                .unwrap();
            answer(
                &client,
                &technician,
                task,
                request,
                outcome,
                values.clone(),
                public,
            )
            .await;
            let ReviewResultResponse::Available(result) =
                client.review_result(auth(), accepted).await.unwrap()
            else {
                panic!("missing answer for {outcome}");
            };
            let result = result.value;
            assert_eq!(result.request_id, accepted.request_id);
            assert_eq!(result.subject, request.subject);
            assert_eq!(result.policy, policy);
            assert_eq!(result.submission_digest, digest(request));
            assert_eq!(result.status, ReviewResultStatus::Answered);
            assert_eq!(result.outcome.as_deref(), Some(outcome));
            assert_eq!(result.result, values);
            assert_eq!(result.public_reason.as_deref(), public);
        }

        // The result carries no visit display. Check a digest computed after changing
        // only samplingVisit, then separately substitute the other visit's subject.
        let mut changed = initial;
        changed.context = retest.context;
        let mut wrong = first.clone();
        wrong.submission_digest = digest(&changed);
        assert_body_error(client.review_result(auth(), &wrong).await.unwrap_err(), 200);
        let mut wrong = first;
        wrong.subject = second.subject;
        assert_body_error(client.review_result(auth(), &wrong).await.unwrap_err(), 200);
    }
    server.abort();
}
