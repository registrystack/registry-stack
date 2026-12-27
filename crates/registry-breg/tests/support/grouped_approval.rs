// SPDX-License-Identifier: Apache-2.0
//! BReg's real PostgreSQL and signed caller boundary. The loopback Review
//! fixture retains the full work digest independently of the Action caller.

use super::*;
use registry_breg_client::{BRegListRequest, BRegRelationshipListRequest};
use registry_review_protocol::{
    canonical_bytes, ContentDigest, PolicyBinding, ReviewGroupSnapshot, ReviewResult,
    ReviewWorkSubmission, SubmissionDigest,
};

#[path = "proposal_review_authority.rs"]
#[allow(dead_code, reason = "The shared authority also serves Proposal tests")]
mod review;

fn project(policy: &PolicyBinding) -> Vec<u8> {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(EVENTS)
        .unwrap()
        .unwrap()
        .to_json_value();
    let authority = source["reviewAuthorities"].take();
    source["reviewAuthorities"] = json!({"local-review":authority["municipal"]});
    let guard = &mut source["actions"]["issue_permit"]["commitGuards"]["approval"];
    guard["authority"] = json!("local-review");
    guard["policy"] = json!(policy);
    guard["requiredAnswers"] = json!(["documents", "inspections"]);
    guard["answerGroups"] = json!({"inspections":{"relationship":"venues","maximumItems":2}});
    source["recordTypes"]["venue"] = json!({
        "route":"venues","primaryDataset":"events","mutationMode":"mutable",
        "classification":"restricted",
        "fields":[{"id":"name","type":"string","maximumLength":80,"required":true,"classification":"restricted"}]
    });
    source["recordTypes"]["booking"] = json!({
        "route":"bookings","primaryDataset":"events","mutationMode":"mutable","tombstone":true,
        "classification":"restricted",
        "fields":[
            {"id":"application","type":"reference","target":"application","required":true,"classification":"restricted"},
            {"id":"venue","type":"reference","target":"venue","required":true,"classification":"restricted"}
        ]
    });
    source["recordTypes"]["application"]["readPaths"] = json!([{
        "id":"venues","through":"booking","to":"venue","route":"venues"
    }]);
    source["accessProfiles"]["permit_issuer"]["permissions"]["records"] = json!([{
        "recordType":"application","operations":["get"],"readableFields":["status"],
        "rowBoundaries":"unrestricted","readPaths":[{"path":"venues","readableFields":["name"]}]
    }]);
    let grants = source["accessProfiles"]["counter"]["permissions"]["records"]
        .as_array_mut()
        .unwrap();
    grants.push(
        json!({"recordType":"venue","operations":["create","get","patch"],
        "rowBoundaries":"unrestricted","readableFields":["name"],"writableFields":["name"]}),
    );
    grants.push(
        json!({"recordType":"booking","operations":["create","get","tombstone"],
        "rowBoundaries":"unrestricted","readableFields":["application","venue"],
        "writableFields":["application","venue"]}),
    );
    serde_json::to_vec(&source).unwrap()
}

fn proof() -> Value {
    json!({"workId":Uuid::new_v4(),"round":1,"requestId":Uuid::new_v4(),"resultId":Uuid::new_v4(),
        "submissionDigest":SubmissionDigest::for_bytes(Uuid::new_v4().as_bytes())})
}

fn options(profile: &str) -> BRegRecordOptions {
    BRegRecordOptions::default()
        .access_profile(profile)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grouped_approval_rechecks_the_complete_live_relationship_before_committing() {
    let policy = PolicyBinding {
        id: "final_decision".into(),
        version: "2".into(),
        digest: ContentDigest::for_bytes(b"grouped-review-policy"),
    };
    let authority = review::LocalAuthority::start_for_registry(policy.clone(), "events").await;
    let service = Submission::start(&project(&policy), "submissions", |service| {
        service.with_review_result_source(Arc::clone(&authority.registry))
    })
    .await;
    let clerk = service.client("counter", "clerk-8", "registry:events:file");
    let worker = service.client("permit-worker", "worker", "registry:events:issue");
    let inspector = service.client("counter", "inspector", "registry:events:inspect");
    let draft = invoke(
        &clerk,
        "save_draft",
        json!({"venue":"Hall","day":"2027-05-04"}),
    )
    .await;
    let id = draft.results()["application"]
        .record_identifier()
        .to_string();
    invoke(
        &clerk,
        "submit_application",
        json!({"applicationId":id,"venue":"Hall","day":"2027-05-04","socialLevel":3}),
    )
    .await;
    let original = clerk
        .get_record("applications", &id, &options("counter"))
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(original.revision_id, "2");
    let counter = clerk
        .registry_contract(Some("counter"))
        .await
        .unwrap()
        .value;
    let BRegDirectWrite::Create(venue) = counter
        .select_direct_write("records.venue.create", "counter")
        .unwrap()
    else {
        panic!("expected venue creation")
    };
    let BRegDirectWrite::Create(booking) = counter
        .select_direct_write("records.booking.create", "counter")
        .unwrap()
    else {
        panic!("expected link creation")
    };
    let BRegDirectWrite::Patch(change) = counter
        .select_direct_write("records.venue.patch", "counter")
        .unwrap()
    else {
        panic!("expected venue update")
    };
    let remove = counter.select_tombstone("booking", "counter").unwrap();
    let book = async |name: &str| {
        let create =
            |body: Value| BRegCreateRequest::new(body.as_object().unwrap().clone()).unwrap();
        let item = clerk
            .create_record(
                &venue,
                &create(json!({"name":name})),
                &key(),
                BRegRecordFormat::Json,
            )
            .await
            .unwrap();
        let link = clerk
            .create_record(
                &booking,
                &create(json!({"application":id,"venue":item.value.data.record_id})),
                &key(),
                BRegRecordFormat::Json,
            )
            .await
            .unwrap();
        (item, link)
    };
    let (first, _) = book("North").await;
    let binding = worker
        .registry_contract(Some("permit_issuer"))
        .await
        .unwrap()
        .value
        .select_action("issue_permit", "permit_issuer")
        .unwrap();
    let target = BRegActionTargetConditionsRequest::new(
        &binding,
        json!({"applicationId":id}).as_object().unwrap().clone(),
    )
    .unwrap();
    let conditions = worker
        .action_target_conditions(&binding, &target)
        .await
        .unwrap()
        .value;

    let approve = async |count: usize| {
        let page = worker
            .list_relationship_records(
                "applications",
                &id,
                "venues",
                &BRegRelationshipListRequest::default().options(options("permit_issuer")),
            )
            .await
            .unwrap()
            .value;
        assert!(page.continuation.is_none());
        assert_eq!(page.value.items.len(), count);
        let entries = page.value.items.iter().map(|record| {
            json!({"item":{"key":record.record_id,"version":record.revision_id.parse::<u64>().unwrap()},"proof":proof()})
        }).collect::<Vec<_>>();
        let snapshot = json!({"decisionPolicy":policy,"display":{"venue":"Hall","day":"2027-05-04","band":"higher"},
            "work":{"type":"decision","answers":{
                "documents":{"entries":[{"proof":proof()}]},
                "inspections":{"relationship":"venues","entries":entries}
            }}
        });
        ReviewGroupSnapshot::read(&snapshot).unwrap();
        let document = json!({"recordId":id,"revision":2,"venue":"Hall","day":"2027-05-04"});
        let wire = json!({"workId":Uuid::new_v4(),"request":{
            "policy":policy,"requesterReference":"application",
            "subject":{"source":"events","type":"application","id":id,"version":"2",
                "digest":ContentDigest::for_bytes(&canonical_bytes(&document).unwrap())},
            "initiator":{"issuer":ISSUER,"principalClaim":"sub","subject":"clerk-8"},
            "firstSubmittedAt":original.domain_data["firstSubmittedAt"],
            "work":{"procedure":"checks","step":"decide","round":1},
            "context":{"mode":"submitted","snapshot":snapshot}
        }});
        let submission: ReviewWorkSubmission = serde_json::from_value(wire.clone()).unwrap();
        (wire, authority.approve_work(&submission))
    };
    let issue = async |wire: &Value, result: &ReviewResult, attempt: &BRegIdempotencyKey| {
        let inputs = json!({"applicationId":id,"band":"higher","approvalRequestId":result.request_id,
            "approvalResultId":result.result_id,"approvalSubmission":wire.to_string()});
        let request = BRegActionInvocationRequest::new(
            &binding,
            inputs.as_object().unwrap().clone(),
            Some(&conditions),
        )
        .unwrap();
        worker.invoke_action(&binding, &request, attempt).await
    };
    let permits = async || {
        inspector
            .list_records(
                "permits",
                &BRegListRequest::default().options(options("inspector")),
            )
            .await
            .unwrap()
            .value
            .value
            .items
    };
    let refused = async |wire: &Value, result: &ReviewResult, status: u16| {
        let error = issue(wire, result, &key()).await.unwrap_err();
        assert_eq!(error.status(), Some(status));
        let current = clerk
            .get_record("applications", &id, &options("counter"))
            .await
            .unwrap()
            .value
            .data;
        assert_eq!(current.revision_id, original.revision_id);
        assert_eq!(current.domain_data["status"], "submitted");
        assert!(permits().await.is_empty());
    };

    let (one, approved) = approve(1).await;
    let mut duplicate = one.clone();
    let answers = &mut duplicate["request"]["context"]["snapshot"]["work"]["answers"];
    answers["documents"]["entries"][0]["proof"] =
        answers["inspections"]["entries"][0]["proof"].clone();
    refused(&duplicate, &approved, 412).await;
    assert_eq!(authority.counts(), (0, 0, 0));
    let mut stale = approved.clone();
    stale.result_id = Uuid::new_v4();
    refused(&one, &stale, 412).await;
    let mut substituted = one.clone();
    substituted["request"]["context"]["snapshot"]["work"]["answers"]["inspections"]["entries"][0]
        ["proof"] = proof();
    refused(&substituted, &approved, 503).await;

    // Each change leaves the conditional application and its ETag alone.
    // The genuine authenticated approval still matches the submitted work.
    let changed_membership = async |wire: &Value, result: &ReviewResult| {
        let (_, reads, results) = authority.counts();
        refused(wire, result, 412).await;
        assert_eq!(authority.counts(), (0, reads + 1, results + 1));
    };
    let (_, second_link) = book("South").await;
    changed_membership(&one, &approved).await;
    let (pair, approved) = approve(2).await;
    let update = BRegPatchRequest::builder()
        .replace("name", json!("North Annex"))
        .unwrap()
        .build()
        .unwrap();
    clerk
        .patch_record(
            &change,
            Uuid::parse_str(&first.value.data.record_id).unwrap(),
            first.metadata.etag().unwrap(),
            &update,
            &key(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    changed_membership(&pair, &approved).await;
    let (changed, approved) = approve(2).await;
    clerk
        .tombstone_record(
            &remove,
            Uuid::parse_str(&second_link.value.data.record_id).unwrap(),
            second_link.metadata.etag().unwrap(),
            &key(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    changed_membership(&changed, &approved).await;

    let (current, approved) = approve(1).await;
    let attempt = key();
    let receipt = issue(&current, &approved, &attempt).await.unwrap().value;
    assert_eq!(receipt.results()["application"].revision(), 3);
    assert_eq!(receipt.results()["permit"].revision(), 1);
    let lookups = authority.counts();
    assert_eq!(
        issue(&current, &approved, &attempt).await.unwrap().value,
        receipt
    );
    assert_eq!(authority.counts(), lookups);
    let committed = permits().await;
    assert_eq!(committed.len(), 1);
    assert_eq!(
        committed[0].domain_data["approvalResultId"],
        json!(approved.result_id)
    );
    let applied = clerk
        .get_record("applications", &id, &options("counter"))
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(applied.revision_id, "3");
    assert_eq!(applied.domain_data["status"], "issued");
    service.finish().await;
}
