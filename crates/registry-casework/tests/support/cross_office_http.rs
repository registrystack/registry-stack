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
