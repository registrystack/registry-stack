// SPDX-License-Identifier: Apache-2.0
//! Exercise the example policy with its actual issuer, producer and profiles.
use super::*;
use registry_casework_client::ReviewResultResponse;

const ISSUER: &str = "https://identity.municipal.example.test";
const MUNICIPAL: &str = "urn:example:municipal";
const PROJECT: &[u8] =
    include_bytes!("../../../../products/casework/examples/certificate-review/casework.yaml");

fn bearer(idp: &MockIdp, identity: &str, kind: &str, scope: &str, audience: &str) -> BearerToken {
    BearerToken::new(idp.mint_token(json!({
        "iss": ISSUER, "aud": audience, "sub": identity, "scope": scope,
        "registry_actor_kind": kind
    })))
    .unwrap()
}

fn refusal(public_reason: Option<String>) -> ReviewTaskDecisionRequest {
    ReviewTaskDecisionRequest {
        decision: DecisionKind::Reject {
            outcome: "rejected".into(),
            reason: Some("private review note".into()),
            public_reason,
            result: None,
        },
    }
}

#[tokio::test]
async fn certificate_approval_and_refusal_use_the_signed_worker_and_release_only_the_public_reason()
{
    let idp = MockIdp::start().await;
    let project = CaseworkProject::read("casework.yaml", PROJECT)
        .unwrap()
        .value;
    project.check().unwrap();
    let expected = project.compile_policy("certificate").unwrap();
    let (_, service, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    db.batch_execute(
        "INSERT INTO casework_teams(team_id,revision) VALUES('certificate-office',1);
         INSERT INTO casework_queue_service(queue_id,team_id,revision)
            VALUES('certificates','certificate-office',1);",
    )
    .await
    .unwrap();
    db.execute(
        "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
            VALUES('certificate-office',$1,'officer','staff')",
        &[&ISSUER],
    )
    .await
    .unwrap();
    let mut issuer = issuer_verifier("municipal", &idp, false);
    issuer.verifier = oidc_verifier_config(ISSUER.to_owned(), vec![MUNICIPAL.to_owned()]);
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service: CaseworkService::new(service.store().clone(), project.clone(), []).unwrap(),
        authenticator: Arc::new(CaseworkAuthenticator::new(&project, vec![issuer]).unwrap()),
        project: Arc::new(project),
    });
    let (client, server) = native_review_client(app).await;
    let worker = "certificate-worker";
    let scope = "casework:request";
    let producer = bearer(&idp, worker, "service", scope, MUNICIPAL);
    let officer = bearer(&idp, "officer", "human", "casework:staff", MUNICIPAL);
    let auth = || CaseworkAuth::new(&producer, "producer");
    let staff = || CaseworkAuth::new(&officer, "staff");
    for denied in [
        bearer(&idp, "permit-worker", "service", scope, MUNICIPAL),
        bearer(&idp, worker, "service", scope, "urn:example:documents"),
        bearer(&idp, worker, "service", "casework:staff", MUNICIPAL),
    ] {
        assert!(client
            .review_policy(CaseworkAuth::new(&denied, "producer"), "certificate")
            .await
            .is_err());
    }
    let policy = client
        .review_policy(auth(), "certificate")
        .await
        .unwrap()
        .value;
    assert_eq!(policy.binding(), expected.binding());
    assert_eq!(policy.purpose, ReviewPurpose::Approval);
    let name = "Casey Example";
    for approved in [true, false] {
        let reference = Uuid::new_v4().to_string();
        let run = Uuid::new_v4().to_string();
        let subject = json!({"application":reference, "name":name, "version":run});
        let request = ReviewCreateRequest {
            policy: policy.binding().into(),
            subject: SubjectBinding {
                source: "counter".into(),
                subject_type: "application".into(),
                id: reference,
                version: run.clone(),
                digest: ContentDigest::for_bytes(
                    &registry_platform_canonical_json::canonicalize_json(&subject).unwrap(),
                ),
            },
            requester_reference: run.clone(),
            title: None,
            first_submitted_at: None,
            initiator: None,
            work: Some(ReviewWork {
                procedure: "approve_document".into(),
                step: "review".into(),
                round: 1,
            }),
            changed_inputs: None,
            compared_submission_digest: None,
            context: ReviewContext::Submitted {
                snapshot: json!({"name":name}),
            },
            result_constraints: None,
        };
        for snapshot in [
            json!({"name":name,"contact":"not for the officer"}),
            json!({"name":"a".repeat(129)}),
        ] {
            let mut bad = request.clone();
            bad.context = ReviewContext::Submitted { snapshot };
            let digest = submission_digest("registry", "counter", &bad).unwrap();
            assert!(client
                .create_or_recover_review_request(auth(), &run, &bad, &digest)
                .await
                .is_err());
        }
        let digest = submission_digest("registry", "counter", &request).unwrap();
        let accepted = client
            .create_or_recover_review_request(auth(), &run, &request, &digest)
            .await
            .unwrap()
            .value;
        let receipt = client
            .review_acceptance(auth(), &accepted)
            .await
            .unwrap()
            .value;
        assert_eq!(receipt.due_at, None);
        let tasks = client
            .review_tasks(staff(), &ReviewStaffingQuery::default())
            .await
            .unwrap()
            .value;
        let [task] = tasks.items.as_slice() else {
            panic!("expected exactly one open certificate task")
        };
        assert_eq!(task.request_id, accepted.request_id);
        let held = client
            .claim_review_task(staff(), task.task_id, task.revision, "open")
            .await
            .unwrap()
            .value;
        let view = client
            .review_task_context(staff(), task.task_id)
            .await
            .unwrap()
            .value;
        assert!(
            matches!(view.context, ReviewTaskContextData::Submitted {snapshot} if snapshot == json!({"name":name}))
        );
        for (key, denied) in [
            ("missing", refusal(None)),
            ("oversized", refusal(Some("é".repeat(129)))),
            (
                "approval-text",
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: Some("unexpected".into()),
                    },
                },
            ),
        ] {
            assert!(client
                .decide_review_task(staff(), task.task_id, held.revision, key, &denied)
                .await
                .is_err());
        }
        let public = (!approved).then(|| "é".repeat(128));
        let decision = if approved {
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            }
        } else {
            refusal(public.clone())
        };
        client
            .decide_review_task(staff(), task.task_id, held.revision, "decide", &decision)
            .await
            .unwrap();
        let ReviewResultResponse::Available(result) =
            client.review_result(auth(), &accepted).await.unwrap()
        else {
            panic!("missing certificate result")
        };
        let result = result.value;
        assert_eq!(
            result.status,
            if approved {
                ReviewResultStatus::Approved
            } else {
                ReviewResultStatus::Rejected
            }
        );
        assert_eq!(
            result.outcome.as_deref(),
            Some(if approved { "approved" } else { "rejected" })
        );
        assert_eq!(result.public_reason, public);
        assert!(result.result.is_none());
        assert!(!serde_json::to_string(&result)
            .unwrap()
            .contains("private review note"));
        assert_eq!(
            client
                .review_acceptance(auth(), &accepted)
                .await
                .unwrap()
                .value
                .available_until,
            Some(result.available_until)
        );
    }
    server.abort();
}
