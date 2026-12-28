// SPDX-License-Identifier: Apache-2.0
//! Signed office requests against the policies in the installed example.
use super::super::municipal_http::{bearer, municipal_router, ISSUER, MUNICIPAL};
use super::*;

fn offices() -> CaseworkProject {
    let project = CaseworkProject::load(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/casework/examples/municipal-review-cross-office/casework.yaml"
    ))
    .unwrap();
    project.check().unwrap();
    assert_eq!(
        project.compile_policy("fire_safety").unwrap().binding(),
        municipal_project()
            .compile_policy("fire_safety")
            .unwrap()
            .binding()
    );
    project
}

fn application(attendance: u32) -> SubjectBinding {
    let id = Uuid::new_v4().to_string();
    let mut application = subject(id.clone(), 1);
    let facts = json!({"recordId":id,"revision":1,"venue":"East Hall","day":"2027-05-04","attendance":attendance});
    let bytes = registry_platform_canonical_json::canonicalize_json(&facts).unwrap();
    application.digest = ContentDigest::for_bytes(&bytes);
    application
}

fn question(
    project: &CaseworkProject,
    subject: &SubjectBinding,
    policy: &str,
    seconds: u32,
) -> TimedReviewCreateRequest {
    let mut request = review_request_for_subject(&subject.id, &Uuid::new_v4().to_string(), ISSUER);
    request.subject = subject.clone();
    request.first_submitted_at = Some("2025-01-01T00:00:00Z".parse().unwrap());
    request.policy = project.compile_policy(policy).unwrap().binding().into();
    request.initiator.as_mut().unwrap().principal_claim = "sub".into();
    request.context = ReviewContext::Submitted {
        snapshot: json!({"venue":"East Hall","day":"2027-05-04"}),
    };
    TimedReviewCreateRequest {
        request,
        expires_after_seconds: seconds,
    }
}

fn worker(idp: &MockIdp) -> BearerToken {
    bearer(
        idp,
        "permit-worker",
        "permit-worker",
        "service",
        "casework:request",
        MUNICIPAL,
    )
}

fn officer(idp: &MockIdp, team: &str) -> BearerToken {
    bearer(idp, team, "officer", "human", "casework:staff", MUNICIPAL)
}

async fn refuse_admission(
    client: &CaseworkClient,
    producer: &BearerToken,
    request: &TimedReviewCreateRequest,
) {
    let digest = timed_submission_digest("registry", "events", request).unwrap();
    let answer = client
        .create_or_recover_timed_review_request(
            CaseworkAuth::new(producer, "producer"),
            &request.request.requester_reference,
            request,
            &digest,
        )
        .await;
    assert!(
        matches!(
            answer,
            Err(CaseworkClientError::Problem {
                status: 400 | 422,
                ..
            })
        ),
        "{answer:?}"
    );
}

#[tokio::test]
async fn offices_return_only_declared_facts_and_distinguish_unable_from_expiry() {
    let idp = MockIdp::start().await;
    let project = offices();
    let (app, _) = municipal_router(&idp, &project).await;
    let (client, server) = native_review_client(app).await;
    let producer = worker(&idp);
    let auth = || CaseworkAuth::new(&producer, "producer");
    for (policy, team, seconds, expected) in [
        (
            "public_places",
            "places-office",
            259200,
            Some(json!({"site":"free"})),
        ),
        (
            "public_places",
            "places-office",
            172800,
            Some(json!({"site":"occupied"})),
        ),
        ("public_places", "places-office", 345600, None),
        (
            "fire_safety",
            "fire-office",
            259200,
            Some(json!({"access":"clear","capacity":240,"conditions":"Keep the east exit open"})),
        ),
        (
            "fire_safety",
            "fire-office",
            172800,
            Some(json!({"access":"blocked","capacity":0,"conditions":"🟢".repeat(200)})),
        ),
        ("fire_safety", "fire-office", 345600, None),
    ] {
        let reviewer = officer(&idp, team);
        let staff = || CaseworkAuth::new(&reviewer, "staff");
        let request = question(&project, &application(240), policy, seconds);
        let mut unrelated = request.clone();
        unrelated.request.context = ReviewContext::Submitted {
            snapshot: json!({"venue":"East Hall","day":"2027-05-04","attendance":240}),
        };
        refuse_admission(&client, &producer, &unrelated).await;
        let binding = admit(&client, &producer, &request).await;
        binding.check_duration(seconds).unwrap();
        let held = claim(&client, &reviewer, &binding).await;
        let view = client
            .review_task_context(staff(), held.task_id)
            .await
            .unwrap()
            .value;
        let ReviewTaskContextData::Submitted { snapshot } = view.context else {
            panic!()
        };
        assert_eq!(snapshot, json!({"venue":"East Hall","day":"2027-05-04"}));
        assert_eq!(view.subject, request.request.subject);
        let policy = view.policy_closure.unwrap();
        assert_eq!(policy.purpose, ReviewPurpose::Answer);
        assert!(policy.stages[0].exclude_initiator);
        assert!(client
            .decide_review_task(staff(), held.task_id, held.revision, "approve", &approve())
            .await
            .is_err());
        let outcome = if expected.is_some() {
            "found"
        } else {
            "unable"
        };
        client
            .decide_review_task(
                staff(),
                held.task_id,
                held.revision,
                "answer",
                &answer(outcome, expected.clone()),
            )
            .await
            .unwrap();
        let terminal = available(client.timed_review_result(auth(), &binding).await.unwrap());
        terminal.check_for(&binding).unwrap();
        assert_eq!(terminal.status, ReviewResultStatus::Answered);
        assert_eq!(terminal.outcome.as_deref(), Some(outcome));
        assert_eq!(terminal.result, expected);
    }
    server.abort();
}

struct Offices {
    idp: MockIdp,
    client: CaseworkClient,
    project: CaseworkProject,
    producer: BearerToken,
}

impl Offices {
    async fn assess(
        &self,
        request: &TimedReviewCreateRequest,
        outcome: &str,
        result: Option<Value>,
    ) -> ReviewAnswerReference {
        let binding = admit(&self.client, &self.producer, request).await;
        let team = if request.request.policy.id == "fire_safety" {
            "fire-office"
        } else {
            "places-office"
        };
        let reviewer = officer(&self.idp, team);
        let held = claim(&self.client, &reviewer, &binding).await;
        self.client
            .decide_review_task(
                CaseworkAuth::new(&reviewer, "staff"),
                held.task_id,
                held.revision,
                "answer",
                &answer(outcome, result),
            )
            .await
            .unwrap();
        let response = available(
            self.client
                .timed_review_result(CaseworkAuth::new(&self.producer, "producer"), &binding)
                .await
                .unwrap(),
        );
        response.check_for(&binding).unwrap();
        ReviewAnswerReference {
            request_id: response.request_id,
            result_id: response.result_id,
            submission_digest: response.submission_digest,
        }
    }

    async fn request(
        &self,
        subject: &SubjectBinding,
        fire_seconds: u32,
        outcome: &str,
    ) -> TimedReviewCreateRequest {
        let places = question(&self.project, subject, "public_places", 259200);
        let fire = question(&self.project, subject, "fire_safety", fire_seconds);
        let place = self
            .assess(&places, "found", Some(json!({"site":"free"})))
            .await;
        let response = self
            .assess(
                &fire,
                outcome,
                Some(
                    json!({"access":"clear","capacity":240,"conditions":"Keep the east exit open"}),
                ),
            )
            .await;
        let mut approval = question(&self.project, subject, "street_event", 259200);
        let proof = ReviewAnswerSubmission {
            display: json!({"venue":"East Hall","day":"2027-05-04","band":"higher","attendance":240,
                "site":"free","access":"clear","capacity":240,"conditions":"Keep the east exit open"}),
            answers: BTreeMap::from([
                ("public_places".into(), place),
                ("fire_safety".into(), response),
            ]),
        };
        approval.request.context = ReviewContext::Submitted {
            snapshot: serde_json::to_value(proof).unwrap(),
        };
        approval
    }
}

fn snapshot(request: &mut TimedReviewCreateRequest) -> &mut Value {
    let ReviewContext::Submitted { snapshot } = &mut request.request.context else {
        panic!()
    };
    snapshot
}

#[tokio::test]
async fn required_answers_check_owner_facts_before_review_and_keep_references_private() {
    let idp = MockIdp::start().await;
    let project = offices();
    let (app, db) = municipal_router(&idp, &project).await;
    let (client, server) = native_review_client(app).await;
    let producer = worker(&idp);
    let office = Offices {
        idp,
        client,
        project,
        producer,
    };
    let client = &office.client;
    let producer = &office.producer;
    let auth = || CaseworkAuth::new(producer, "producer");
    let mut request = office.request(&application(240), 259200, "found").await;
    let original = snapshot(&mut request).clone();
    let display = original["display"].clone();
    let mut other = office.request(&application(240), 259200, "found").await;
    let unrelated = snapshot(&mut other)["answers"]["fire_safety"].clone();
    let mut flat = request.clone();
    *snapshot(&mut flat) = display.clone();
    refuse_admission(client, producer, &flat).await;
    for (path, bad) in [
        ("/answers", json!({})),
        ("/answers/fire_safety", unrelated),
        (
            "/answers/public_places",
            original["answers"]["fire_safety"].clone(),
        ),
        ("/answers/public_places/resultId", json!(Uuid::new_v4())),
        ("/answers/fire_safety/requestId", json!(Uuid::new_v4())),
        (
            "/answers/fire_safety/submissionDigest",
            json!(ContentDigest::for_bytes(b"other")),
        ),
        ("/display/venue", json!("West Hall")),
        ("/display/day", json!("2027-05-05")),
        ("/display/site", json!("occupied")),
        ("/display/access", json!("blocked")),
        ("/display/capacity", json!(500)),
        ("/display/conditions", json!("No conditions")),
    ] {
        let mut changed = request.clone();
        *snapshot(&mut changed).pointer_mut(path).unwrap() = bad;
        refuse_admission(client, producer, &changed).await;
    }
    let mut changed = request.clone();
    changed.request.initiator.as_mut().unwrap().subject = "other".into();
    refuse_admission(client, producer, &changed).await;
    let mut changed = request.clone();
    changed.request.first_submitted_at = None;
    refuse_admission(client, producer, &changed).await;
    let mut changed = request.clone();
    changed.request.subject.version = "2".into();
    refuse_admission(client, producer, &changed).await;
    for (seconds, outcome) in [(3600, "found"), (259200, "unable")] {
        let bad = office.request(&application(240), seconds, outcome).await;
        refuse_admission(client, producer, &bad).await;
    }
    let n: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_requests WHERE policy_id='street_event'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0);
    let binding = admit(client, producer, &request).await;
    assert_eq!(admit(client, producer, &request).await, binding);
    let officer = officer(&office.idp, "permit-office");
    let staff = || CaseworkAuth::new(&officer, "staff");
    let held = claim(client, &officer, &binding).await;
    let view = client
        .review_task_context(staff(), held.task_id)
        .await
        .unwrap()
        .value;
    let ReviewTaskContextData::Submitted { snapshot: shown } = view.context else {
        panic!()
    };
    assert_eq!(shown, display);
    client
        .decide_review_task(staff(), held.task_id, held.revision, "approve", &approve())
        .await
        .unwrap();
    let terminal = available(client.timed_review_result(auth(), &binding).await.unwrap());
    terminal.check_for(&binding).unwrap();
    assert_eq!(terminal.status, ReviewResultStatus::Approved);
    assert_eq!(
        terminal.submission_digest,
        timed_submission_digest("registry", "events", &request).unwrap()
    );
    server.abort();
}

#[tokio::test]
async fn an_ordinary_decision_rechecks_answer_retention_and_bounds_the_public_explanation() {
    ordinary_decision(false).await;
}

#[tokio::test]
async fn two_three_day_answers_allow_one_bound_ordinary_approval() {
    ordinary_decision(true).await;
}

async fn ordinary_decision(retained: bool) {
    let idp = MockIdp::start().await;
    let project = offices();
    let (app, db) = municipal_router(&idp, &project).await;
    let (client, server) = native_review_client(app).await;
    let producer = worker(&idp);
    let office = Offices {
        idp,
        client,
        project,
        producer,
    };
    let client = &office.client;
    let auth = || CaseworkAuth::new(&office.producer, "producer");
    let reviewer = officer(&office.idp, "permit-office");
    let staff = || CaseworkAuth::new(&reviewer, "staff");
    let seconds = if retained { 259200 } else { 345600 };
    let mut request = office.request(&application(240), seconds, "found").await;
    let fire: Uuid = serde_json::from_value(
        snapshot(&mut request)["answers"]["fire_safety"]["requestId"].clone(),
    )
    .unwrap();
    let request = request.request;
    let digest = submission_digest("registry", "events", &request).unwrap();
    let create = || {
        client.create_or_recover_review_request(
            auth(),
            &request.requester_reference,
            &request,
            &digest,
        )
    };
    let accepted = create().await.unwrap().value;
    assert_eq!(create().await.unwrap().value, accepted);
    let read = client
        .review_acceptance(auth(), &accepted)
        .await
        .unwrap()
        .value;
    assert!(read.timed_binding().is_none());
    let page = client
        .review_tasks(staff(), &ReviewStaffingQuery::default())
        .await
        .unwrap()
        .value;
    let task = page
        .items
        .iter()
        .find(|item| item.request_id == accepted.request_id)
        .unwrap();
    let held = client
        .claim_review_task(staff(), task.task_id, task.revision, "claim")
        .await
        .unwrap()
        .value;
    if retained {
        assert_eq!(held.queue, "permits");
        let shown = client
            .review_task_context(staff(), held.task_id)
            .await
            .unwrap()
            .value;
        let ReviewTaskContextData::Submitted { snapshot: shown } = shown.context else {
            panic!()
        };
        assert_eq!(
            shown,
            json!({"venue":"East Hall","day":"2027-05-04","band":"higher",
            "attendance":240,"site":"free","access":"clear","capacity":240,"conditions":"Keep the east exit open"})
        );
        client
            .decide_review_task(staff(), held.task_id, held.revision, "approve", &approve())
            .await
            .unwrap();
        let ReviewResultResponse::Available(result) =
            client.review_result(auth(), &accepted).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(result.value.status, ReviewResultStatus::Approved);
        assert_eq!(result.value.public_reason, None);
        assert_eq!(result.value.submission_digest, digest);
        assert_eq!(create().await.unwrap().value, accepted);
        let row = db.query_one("SELECT count(*), count(DISTINCT request_id) FROM casework_review_results WHERE status='approved'",&[]).await.unwrap();
        assert_eq!((row.get::<_, i64>(0), row.get::<_, i64>(1)), (1, 1));
        server.abort();
        return;
    }
    // Inject retention loss only in this disposable schema. Both authorities
    // actually answered, and the approval was already admitted and claimed.
    let affected = db
        .execute(
            "WITH lost AS (UPDATE casework_review_results SET available_until=clock_timestamp()
           WHERE request_id=$1 RETURNING available_until)
         UPDATE casework_review_requests SET result_available_until=lost.available_until
           FROM lost WHERE request_id=$1",
            &[&fire],
        )
        .await
        .unwrap();
    assert_eq!(affected, 1);
    let blocked = client
        .decide_review_task(staff(), held.task_id, held.revision, "approve", &approve())
        .await;
    assert!(
        matches!(
            blocked,
            Err(CaseworkClientError::Problem { status: 409, .. })
        ),
        "{blocked:?}"
    );
    assert!(matches!(
        client.review_result(auth(), &accepted).await.unwrap(),
        ReviewResultResponse::Pending { .. }
    ));
    let refuse = |n| ReviewTaskDecisionRequest {
        decision: DecisionKind::Reject {
            outcome: "rejected".into(),
            reason: Some("Staff explanation".into()),
            public_reason: Some("🟢".repeat(n)),
            result: None,
        },
    };
    assert!(client
        .decide_review_task(
            staff(),
            held.task_id,
            held.revision,
            "too-long",
            &refuse(129)
        )
        .await
        .is_err());
    client
        .decide_review_task(staff(), held.task_id, held.revision, "refuse", &refuse(128))
        .await
        .unwrap();
    let ReviewResultResponse::Available(result) =
        client.review_result(auth(), &accepted).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(result.value.status, ReviewResultStatus::Rejected);
    assert_eq!(result.value.public_reason, Some("🟢".repeat(128)));
    assert!(!serde_json::to_string(&result.value)
        .unwrap()
        .contains("Staff explanation"));
    assert_eq!(result.value.submission_digest, digest);
    server.abort();
}
