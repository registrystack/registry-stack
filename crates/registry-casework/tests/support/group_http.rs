// SPDX-License-Identifier: Apache-2.0
//! The owner, including at the existing v1 endpoints, must never accept a
//! decision with incomplete evidence or an unconfigured membership reader.
use super::*;

#[tokio::test]
async fn a_group_policy_has_no_plain_or_unverified_approval_path() {
    let idp = MockIdp::start().await;
    let mut project = policies(&idp.issuer());
    let source = project.compile_policy("fire_safety").unwrap().binding();
    let approval = project
        .review_policies
        .iter_mut()
        .find(|p| p.id == "street_event")
        .unwrap();
    approval.answer_roles = serde_json::from_value(json!({
        "plots":{"policy":source,"procedure":"inspect","step":"look","cardinality":"each",
                 "relationship":"plots","maximumItems":2,"outcomes":["found"]}
    }))
    .unwrap();
    let binding = project.compile_policy("street_event").unwrap().binding();
    let (app, _, _, _, _, _, db) = app_with_project(&idp, project).await;
    let mut request = independent_request(&idp);
    request.policy = binding.clone().into();
    let plain = json!({"request":request,"workId":Uuid::new_v4()});
    let display = plain["request"]["context"]["snapshot"].clone();
    assert!(
        post(&app, &idp, REVIEW_REQUESTS_PATH, "plain", &json!(request))
            .await
            .status()
            .is_client_error()
    );
    assert!(post(&app, &idp, WORK, "plain-work", &plain)
        .await
        .status()
        .is_client_error());
    let mut envelope = plain;
    envelope["request"]["context"]["snapshot"] = json!({
        "display":display,"decisionPolicy":binding,
        "work":{"type":"decision","answers":{"plots":{"relationship":"plots","entries":[{
            "item":{"key":Uuid::new_v4(),"version":1},
            "proof":{"workId":Uuid::new_v4(),"round":1,"requestId":Uuid::new_v4(),
                     "resultId":Uuid::new_v4(),"submissionDigest":ContentDigest::for_bytes(b"asserted")}
        }]}}}
    });
    let refused = post(&app, &idp, WORK, "no-reader", &envelope).await;
    assert!(!refused.status().is_success());
    let counts = db.query_one("SELECT (SELECT count(*) FROM casework_review_requests), (SELECT count(*) FROM casework_review_group_work)",&[]).await.unwrap();
    assert_eq!(counts.get::<_, i64>(0), 0);
    assert_eq!(counts.get::<_, i64>(1), 0);
}
