// SPDX-License-Identifier: Apache-2.0
//! A returned review resumes only over the submission BReg compared with.
//!
//! BReg and Casework meet only over their public HTTP contracts here.

use super::*;

/// The Casework task queues that hold work, as (technical check,
/// authorization), read by reviewers who have decided nothing.
async fn open_tasks(journey: &CurrentSourceJourney) -> (Vec<Value>, Vec<Value>) {
    let technical = journey.human("reviewer-two", "casework:technical-reviewer");
    let authorizer = journey.human("authorizer-one", "casework:authorizer");
    (
        pattern_tasks(
            &journey.casework_url,
            &technical,
            "technical-reviewer",
            "technical-checks",
        )
        .await,
        pattern_tasks(
            &journey.casework_url,
            &authorizer,
            "authorizer",
            "authorizations",
        )
        .await,
    )
}

/// The stored create request, and the acceptance once Casework gave one.
async fn stored_submission(
    journey: &CurrentSourceJourney,
    proposal: &BRegProposal,
    version: i64,
) -> (Value, Option<Value>) {
    let row = journey
        .fixture
        .database
        .admin
        .query_one(
            "SELECT create_request,accepted_binding
               FROM registry_internal.registry_proposal_review_submissions
              WHERE proposal_id=$1 AND submission_version=$2",
            &[&Uuid::parse_str(proposal.id()).unwrap(), &version],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

/// Run BReg's review worker until submission `version` of the Proposal and its
/// result, once it has one, reach `expected`.
pub(super) async fn run_review_authority_until(
    journey: &CurrentSourceJourney,
    proposal: &BRegProposal,
    version: i64,
    expected: (&str, Option<&str>),
) {
    let id = Uuid::parse_str(proposal.id()).unwrap();
    let mut reached = (String::new(), None::<String>);
    for _ in 0..12 {
        registry_breg::review_store::run_review_authority_once_for_test(
            &journey.fixture.pool,
            &journey.authorities,
            &journey.fixture.mutations,
        )
        .await
        .unwrap();
        let row = journey
            .fixture
            .database
            .admin
            .query_one(
                "SELECT s.state,r.result->>'status'
                   FROM registry_internal.registry_proposal_review_submissions s
                   LEFT JOIN registry_internal.registry_proposal_review_results r
                     USING (action_id,proposal_id,submission_version)
                  WHERE s.proposal_id=$1 AND s.submission_version=$2",
                &[&id, &version],
            )
            .await
            .unwrap();
        reached = (row.get(0), row.get(1));
        if (reached.0.as_str(), reached.1.as_deref()) == expected {
            return;
        }
    }
    panic!("version {version} reached {reached:?}, not {expected:?}");
}

/// The authorizer returns submission `version`, BReg records that result, and
/// the author starts a revision that corrects the address. BReg ends its
/// hand-off of the returned submission before it sends the next one.
async fn return_and_revise(
    journey: &CurrentSourceJourney,
    author: &BaseRegistryClient,
    proposal: &BRegProposal,
    version: i64,
    address: &str,
) -> BRegProposal {
    let (technical, authorization) = open_tasks(journey).await;
    assert!(technical.is_empty(), "{technical:?}");
    assert_eq!(authorization.len(), 1);
    pattern_decide(
        &journey.casework_url,
        &journey.human("authorizer-one", "casework:authorizer"),
        "authorizer",
        &authorization[0],
        &format!("compared-return-{version}"),
        json!({"type":"changes-requested","outcome":"changes-requested","reason":"Correct the address"}),
    )
    .await;
    run_review_authority_until(
        journey,
        proposal,
        version,
        ("accepted", Some("changes-requested")),
    )
    .await;
    let returned = author.read_proposal(proposal).await.unwrap().value;
    let mut input = serde_json::to_value(returned.input()).unwrap();
    input["addressLine"] = json!(address);
    let revise = author
        .prepare_proposal(
            &returned,
            "revise",
            json!({"input": input}),
            &key(&format!("compared-revise-{version}")),
        )
        .unwrap();
    let revised = author.execute_proposal(&revise).await.unwrap().value;
    run_review_authority_until(
        journey,
        proposal,
        version,
        ("cancelled", Some("changes-requested")),
    )
    .await;
    revised
}

/// Submit the revision `draft` as submission `version`.
async fn submit(author: &BaseRegistryClient, draft: &BRegProposal, version: i64) -> BRegProposal {
    let submit = author
        .prepare_proposal(
            draft,
            "submit",
            json!({}),
            &key(&format!("compared-submit-{version}")),
        )
        .unwrap();
    author.execute_proposal(&submit).await.unwrap().value
}

async fn carried_approvals(journey: &CurrentSourceJourney, accepted: &Value) -> i64 {
    journey
        .admin
        .query_one(
            "SELECT count(*) FROM casework_review_carried_approvals WHERE request_id=$1",
            &[&Uuid::parse_str(accepted["requestId"].as_str().unwrap()).unwrap()],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_returned_review_resumes_only_over_the_submission_breg_compared_with() {
    let mut source = canonical_source();
    // BReg names changed inputs only for a declarative plan.
    source["actions"]["correct-address"]["plan"] = json!({"type":"fixed","effects":[{
    "id":"facility-address","target":{"fromInput":"facility"},"operation":"patch","set":{
        "address-line":{"fromInput":"address-line"},
        "city":{"fromInput":"city"},
        "postal-code":{"fromInput":"postal-code"}
    }}]});
    source.as_object_mut().unwrap().remove("actionPlans");
    let journey = start_current_source(
        source,
        "correct-address",
        ApprovalPattern::TechnicalThenAuthorization,
    )
    .await;
    let author = author_client(&journey.breg_url, &journey.idp);
    let (_, first) = start_proposal(&journey.fixture, &journey.breg_url, &journey.idp, 24).await;
    let accepted = ("accepted", None);
    run_review_authority_until(&journey, &first, 1, accepted).await;
    let (_, first_accepted) = stored_submission(&journey, &first, 1).await;
    let first_accepted = first_accepted.unwrap();
    let (technical, _) = open_tasks(&journey).await;
    assert_eq!(technical.len(), 1);
    pattern_decide(
        &journey.casework_url,
        &journey.human("reviewer-one", "casework:technical-reviewer"),
        "technical-reviewer",
        &technical[0],
        "compared-technical",
        json!({"type":"approve","outcome":"approved"}),
    )
    .await;

    // Version 2 corrects the address of the round Casework holds: the review
    // resumes at authorization with the technical approval carried.
    let draft = return_and_revise(&journey, &author, &first, 1, "4 Civic Road").await;
    let second = submit(&author, &draft, 2).await;
    let (create, _) = stored_submission(&journey, &second, 2).await;
    assert_eq!(create["changedInputs"], json!(["address-line"]));
    assert_eq!(
        create["comparedSubmissionDigest"],
        first_accepted["submissionDigest"]
    );
    let backup = schema_backup::SchemaBackup::take(&journey.admin).await;
    run_review_authority_until(&journey, &second, 2, accepted).await;
    let (_, second_accepted) = stored_submission(&journey, &second, 2).await;
    let second_accepted = second_accepted.unwrap();
    let (technical, authorization) = open_tasks(&journey).await;
    assert!(technical.is_empty(), "{technical:?}");
    assert_eq!(authorization.len(), 1);
    assert_eq!(carried_approvals(&journey, &second_accepted).await, 1);

    // Casework then loses version 2 to a database restore. BReg still
    // compares version 3 with version 2, which this Casework never saw, so
    // the review starts again at the technical check with nothing carried.
    let draft = return_and_revise(&journey, &author, &second, 2, "5 Civic Road").await;
    backup.restore(&journey.admin).await;
    let third = submit(&author, &draft, 3).await;
    let (create, _) = stored_submission(&journey, &third, 3).await;
    assert_eq!(create["changedInputs"], json!(["address-line"]));
    assert_eq!(
        create["comparedSubmissionDigest"],
        second_accepted["submissionDigest"]
    );
    assert!(
        !create.to_string().contains("Civic Road"),
        "names and digests only: {create}"
    );
    run_review_authority_until(&journey, &third, 3, accepted).await;
    let (_, third_accepted) = stored_submission(&journey, &third, 3).await;
    let (technical, authorization) = open_tasks(&journey).await;
    assert_eq!(technical.len(), 1);
    assert!(authorization.is_empty(), "{authorization:?}");
    assert_eq!(
        technical[0]["requestId"],
        third_accepted.as_ref().unwrap()["requestId"]
    );
    assert_eq!(
        carried_approvals(&journey, &third_accepted.unwrap()).await,
        0
    );
    journey.finish().await;
}
