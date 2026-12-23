// SPDX-License-Identifier: Apache-2.0
//! Genuine end-to-end verification of an authored reviewed BReg disposition:
//! BReg record read (`breg.read-record/v1`) -> Casework approval decision
//! (`ask-for-decision`) -> guarded BReg immediate write (`breg.invoke-action/v1`
//! with `ifUnchanged`).
//!
//! Starts from an empty Coordinator project containing only installed reusable
//! capabilities (wired to real `bregctl generate actions` output and real
//! `caseworkctl check` policy identity), authors, reopens, checks, tests,
//! packages, and runs that exact packaged artifact against live `breg`,
//! `casework`, and `coordinator` executables over public HTTP contracts with
//! zero direct database edits.
//!
//! Test boundary: authentication uses the shared synthetic loopback OIDC
//! fixture (`office_answer::LocalDistrictIssuer`) rather than an external
//! identity provider.

#![cfg(feature = "postgres-test")]

#[path = "support/breg_service.rs"]
mod breg_service;
#[allow(dead_code)]
#[path = "support/office_answer/mod.rs"]
mod office_answer;
#[path = "support/reviewed_disposition/mod.rs"]
mod reviewed_disposition;
mod support;

use std::{collections::BTreeSet, time::Duration};

use breg_service::LostResponse;
use office_answer::{
    casework::NativeCasework, coordinator::NativeCoordinator, require_distinct_databases,
    services::CaseworkProxy, CASEWORK_PRODUCER_CLIENT, CASEWORK_PRODUCER_SUBJECT, PRIVATE_CANARY,
};
use registry_breg_client::{
    BRegActionBinding, BRegActionInvocationRequest, BRegActionTargetConditionsRequest,
    BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey, BRegMetadataSelectionErrorKind,
    BRegPatchRequest, BRegProblemCode, BRegRecordFormat, BRegRecordOptions, BaseRegistryClient,
    BaseRegistryClientError,
};
use registry_casework_client::{
    DecisionKind, ReviewRequestLifecycle, ReviewResultResponse, ReviewResultStatus, ReviewTask,
    ReviewTaskContextData,
};
use reviewed_disposition::{
    breg_fixture::{
        review_content_digest, CopyRequestSnapshot, DispositionBreg, ReviewTuple,
        APPROVAL_NOT_SUBMITTED_GUARD_REASON, APPROVED_DISPOSITION, BREG_APPROVER_PROFILE,
        BREG_APPROVER_SCOPE, BREG_CUSTODY_CLIENT, BREG_CUSTODY_PROFILE, BREG_CUSTODY_SCOPE,
        BREG_CUSTODY_SUBJECT, BREG_SEED_CLIENT, BREG_SETUP_PROFILE, BREG_SETUP_SCOPE,
        COPY_APPROVAL_ACTION_ID, COPY_REQUEST_COLLECTION, COPY_REQUEST_RECORD_TYPE,
        COPY_REVISE_ACTION_ID, INITIAL_DISPOSITION, NOT_RELEASED_STATUS,
    },
    start_casework, start_district_issuer, AuthoredDispositionProject, CENTRAL_OFFICE_QUEUE,
    COPIES_SOURCE_NAMESPACE,
};
use serde_json::{json, Map, Value};
use sha2::{Digest as _, Sha256};

const DOC_ID_V1: &str = "00000000-0000-4000-8000-000000000101";
const VERSION_ID_V1: &str = "00000000-0000-4000-8000-000000000201";
const VERSION_ID_V2: &str = "00000000-0000-4000-8000-000000000202";
const GRANTEE_KIND_HUMAN: &str = "human";

fn copy_bytes_digest(payload: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(payload)))
}

fn assert_no_canary(label: &str, value: &Value) {
    assert!(
        !value.to_string().contains(PRIVATE_CANARY),
        "{label} must never disclose the private canary"
    );
}

fn expect_breg_problem<T>(
    label: &str,
    result: Result<T, BaseRegistryClientError>,
    expected_status: u16,
    expected_code: BRegProblemCode,
) -> BaseRegistryClientError {
    let Err(error) = result else {
        panic!(
            "{label}: unexpectedly succeeded instead of HTTP {expected_status} {expected_code:?}"
        );
    };
    assert_breg_problem(label, &error, expected_status, expected_code);
    error
}

fn assert_breg_problem(
    label: &str,
    error: &BaseRegistryClientError,
    expected_status: u16,
    expected_code: BRegProblemCode,
) {
    assert_eq!(
        error.status(),
        Some(expected_status),
        "{label}: expected HTTP {expected_status}, got status={:?} kind={}",
        error.status(),
        error.kind()
    );
    assert_eq!(
        error.problem_code(),
        Some(expected_code),
        "{label}: expected problem {:?}, got {:?}",
        expected_code,
        error.problem_code()
    );
}

async fn assert_casework_review_context(
    casework: &NativeCasework,
    task: &ReviewTask,
    seeded: &CopyRequestSnapshot,
    tuple: &ReviewTuple<'_>,
) {
    let expected_policy = casework.policy_for_office(CENTRAL_OFFICE_QUEUE);
    assert_eq!(task.subject.source, COPIES_SOURCE_NAMESPACE);
    assert_eq!(task.subject.subject_type, COPY_REQUEST_RECORD_TYPE);
    assert_eq!(task.subject.id, seeded.record_id);
    assert_eq!(task.subject.version, "1");
    assert!(
        task.subject.digest.as_str() == seeded.fingerprint,
        "Casework subject digest must match source-supplied review digest"
    );
    assert!(
        task.subject.digest.as_str() != seeded.content_digest,
        "Casework subject review fingerprint must stay distinct from copy contentDigest"
    );

    let context = casework
        .read_context(CENTRAL_OFFICE_QUEUE, task.task_id)
        .await;
    assert_eq!(context.task_id, task.task_id);
    assert_eq!(context.request_id, task.request_id);
    assert_eq!(context.requester_reference, seeded.record_id);
    assert_eq!(context.subject, task.subject);
    assert_eq!(&context.policy, expected_policy);
    match &context.context {
        ReviewTaskContextData::Submitted { snapshot } => {
            assert_eq!(
                snapshot,
                &json!({
                    "proposedCopy": tuple.proposed_copy,
                    "documentId": tuple.document_id,
                    "versionId": tuple.version_id,
                    "contentDigest": tuple.content_digest,
                    "granteeSubject": tuple.grantee_subject,
                    "granteeKind": tuple.grantee_kind
                }),
                "Casework disclosure must carry only the six allowed review fields"
            );
            assert_no_canary("casework context snapshot", snapshot);
        }
        other => panic!("expected submitted Casework context, got {other:?}"),
    }
}

async fn assert_casework_decision_receipt(
    casework: &NativeCasework,
    task: &ReviewTask,
    expected_lifecycle: ReviewRequestLifecycle,
    expected_status: ReviewResultStatus,
    expected_outcome: &str,
) {
    let expected_policy = casework.policy_for_office(CENTRAL_OFFICE_QUEUE);
    let view = casework.review_request(task.request_id).await;
    assert_eq!(view.request_id, task.request_id);
    assert_eq!(view.subject, task.subject);
    assert_eq!(&view.policy, expected_policy);
    assert_eq!(view.requester_reference, task.subject.id);
    assert_eq!(view.lifecycle, expected_lifecycle);

    let accepted = casework
        .producer_accepted_for_request(task.request_id, task)
        .await;
    match casework.review_result(&accepted).await {
        ReviewResultResponse::Available(complete) => {
            let receipt = &complete.value;
            assert!(
                !receipt.result_id.is_nil(),
                "Casework decision receipt must carry a non-nil resultId"
            );
            assert_eq!(receipt.request_id, task.request_id);
            assert_eq!(receipt.subject, task.subject);
            assert_eq!(&receipt.policy, expected_policy);
            assert_eq!(receipt.submission_digest, accepted.submission_digest);
            assert_eq!(receipt.status, expected_status);
            assert_eq!(receipt.outcome.as_deref(), Some(expected_outcome));
        }
        other => panic!("expected available Casework decision receipt, got {other:?}"),
    }
}

#[test]
fn review_content_digest_is_canonical_and_scoped_to_review_fields() {
    let copy_v1 = copy_bytes_digest(b"%PDF-1.4 certified extract v1");
    let copy_v2 = copy_bytes_digest(b"%PDF-1.4 certified extract v2");
    let base = ReviewTuple {
        proposed_copy: "Certified extract v1",
        document_id: DOC_ID_V1,
        version_id: VERSION_ID_V1,
        content_digest: &copy_v1,
        grantee_subject: "citizen-recipient-42",
        grantee_kind: GRANTEE_KIND_HUMAN,
    };
    let d1 = review_content_digest(&base);
    let d2 = review_content_digest(&base);
    assert_eq!(d1, d2);
    assert!(d1.starts_with("sha256:") && d1.len() == 71);
    assert!(
        d1 != copy_v1,
        "review fingerprint must stay distinct from raw copy contentDigest"
    );

    // Every one of the six reviewed facts must affect the canonical fingerprint.
    let mut changed_copy = base;
    changed_copy.proposed_copy = "Certified extract v2";
    assert_ne!(d1, review_content_digest(&changed_copy));

    let mut changed_doc = base;
    changed_doc.document_id = "00000000-0000-4000-8000-000000000109";
    assert_ne!(d1, review_content_digest(&changed_doc));

    let mut changed_version = base;
    changed_version.version_id = VERSION_ID_V2;
    assert_ne!(d1, review_content_digest(&changed_version));

    let mut changed_digest = base;
    changed_digest.content_digest = &copy_v2;
    assert_ne!(d1, review_content_digest(&changed_digest));

    let mut changed_grantee = base;
    changed_grantee.grantee_subject = "citizen-recipient-99";
    assert_ne!(d1, review_content_digest(&changed_grantee));

    let mut changed_kind = base;
    changed_kind.grantee_kind = "service";
    assert_ne!(d1, review_content_digest(&changed_kind));
}

#[test]
fn denied_patch_and_action_wire_bodies_match_typed_breg_contracts() {
    let valid_patch = disposition_replace_patch_wire_bytes();
    assert_eq!(validate_patch_wire_body(&valid_patch), Ok(()));
    assert_eq!(
        serde_json::from_slice::<Value>(&valid_patch).expect("parse valid patch JSON"),
        json!([{
            "op": "replace",
            "path": "/data/disposition",
            "value": APPROVED_DISPOSITION,
        }])
    );

    // Malformed /disposition (missing /data prefix) must be rejected before HTTP.
    let malformed_patch = serde_json::to_vec(&json!([{
        "op": "replace",
        "path": "/disposition",
        "value": APPROVED_DISPOSITION,
    }]))
    .expect("serialize malformed patch");
    assert!(
        validate_patch_wire_body(&malformed_patch).is_err(),
        "PATCH without /data/ prefix must fail pre-HTTP contract check"
    );

    let sample_record_id = "00000000-0000-4000-8000-000000000099";
    let valid_approval = serde_json::to_vec(&json!({
        "input": { "requestId": sample_record_id },
        "preconditions": { "requestId": { "ifMatch": "\"rev-1\"" } },
    }))
    .expect("serialize valid approval wire body");
    assert_eq!(
        validate_action_wire_body(&valid_approval, sample_record_id, &["requestId"]),
        Ok(())
    );

    let copy_digest = copy_bytes_digest(b"%PDF-1.4 shape check");
    let tuple = ReviewTuple {
        proposed_copy: "Certified extract v1",
        document_id: DOC_ID_V1,
        version_id: VERSION_ID_V2,
        content_digest: &copy_digest,
        grantee_subject: "citizen-recipient-42",
        grantee_kind: GRANTEE_KIND_HUMAN,
    };
    let valid_revise = serde_json::to_vec(&json!({
        "input": {
            "requestId": sample_record_id,
            "versionId": VERSION_ID_V2,
            "contentDigest": copy_digest,
            "fingerprint": review_content_digest(&tuple),
        },
        "preconditions": { "requestId": { "ifMatch": "\"rev-2\"" } },
    }))
    .expect("serialize valid revise wire body");
    assert_eq!(
        validate_action_wire_body(
            &valid_revise,
            sample_record_id,
            &["requestId", "versionId", "contentDigest", "fingerprint"],
        ),
        Ok(())
    );

    // Missing preconditions must be rejected before HTTP so 403 cannot mask it.
    let missing_preconditions = serde_json::to_vec(&json!({
        "input": { "requestId": sample_record_id },
    }))
    .expect("serialize action body missing preconditions");
    assert!(
        validate_action_wire_body(&missing_preconditions, sample_record_id, &["requestId"])
            .is_err(),
        "action body without preconditions must fail pre-HTTP contract check"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built BReg, Casework, and Coordinator executables and disposable local PostgreSQL 18 databases"]
async fn narrowest_happy_path_authors_and_records_single_disposition_distinct_from_release() {
    let (coordinator_db, _casework_db) = require_distinct_databases();
    let issuer = start_district_issuer().await;
    let breg = DispositionBreg::start(&issuer, &coordinator_db).await;
    let casework = start_casework(&issuer).await;

    let project = AuthoredDispositionProject::author_from_empty_project(
        casework.policy_for_office(CENTRAL_OFFICE_QUEUE),
        &breg.action_contracts_bytes(),
        &breg.submitted_event(),
    );
    assert_eq!(project.receipt_proves, "disposition-only");
    assert!(
        project.explain_mentions_action,
        "coordinatorctl check --explain must project {COPY_APPROVAL_ACTION_ID}"
    );

    let mut breg_proxy = LostResponse::observe_action_for_profile(
        &breg.base_url,
        COPY_APPROVAL_ACTION_ID,
        BREG_APPROVER_PROFILE,
    );
    let casework_proxy = CaseworkProxy::start(casework.origin.clone()).await;
    let spec = project.coordinator_spec(&breg_proxy.base_url, &casework_proxy.origin, &issuer);
    let coordinator = NativeCoordinator::start_packaged(
        &issuer,
        spec,
        project.package_dir.clone(),
        project.package_digest.clone(),
    )
    .await;
    coordinator.verify_pinned_package(&project.package_dir, &project.package_digest);
    breg.deliver_events_to(&coordinator);

    let copy_digest_v1 = copy_bytes_digest(b"%PDF-1.4 certified extract v1");
    let happy_tuple = ReviewTuple {
        proposed_copy: "Certified extract v1",
        document_id: DOC_ID_V1,
        version_id: VERSION_ID_V1,
        content_digest: &copy_digest_v1,
        grantee_subject: "citizen-recipient-42",
        grantee_kind: GRANTEE_KIND_HUMAN,
    };
    let seeded = breg
        .seed_copy_request(&issuer, &happy_tuple, PRIVATE_CANARY, "seed-happy-1")
        .await;
    assert_eq!(seeded.revision_number(), 1);
    assert_eq!(seeded.disposition, INITIAL_DISPOSITION);
    assert_eq!(seeded.release_status, NOT_RELEASED_STATUS);

    let run = breg.started_run(&seeded.record_id).await;

    let task = casework
        .wait_for_open_task_in_queue(
            CENTRAL_OFFICE_QUEUE,
            &seeded.record_id,
            Duration::from_secs(20),
        )
        .await;
    assert_casework_review_context(&casework, &task, &seeded, &happy_tuple).await;

    coordinator
        .wait_for_active_wait(run, "wait-work-2", Duration::from_secs(20))
        .await;

    let claimed = casework
        .claim(
            CENTRAL_OFFICE_QUEUE,
            task.task_id,
            task.revision,
            "claim-happy-1",
        )
        .await;
    casework
        .decide(
            CENTRAL_OFFICE_QUEUE,
            claimed.task_id,
            claimed.revision,
            "decide-happy-1",
            DecisionKind::Approve {
                outcome: "approve".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("real Casework approval succeeds");

    // Public operator API wake-up (zero direct DB edits). Respects the real read floor.
    coordinator.check_now(run, "wait-work-2").await;

    let status = coordinator
        .wait_for_state(run, "finished", Duration::from_secs(60))
        .await;
    let inspect = coordinator.inspect(run).await;
    assert_no_canary("happy status", &status);
    assert_no_canary("happy inspect", &inspect);
    assert_eq!(status["outcome"], "end-1");
    assert_eq!(inspect["followUp"]["office"], "intake");
    assert_eq!(inspect["waits"], json!([]));

    let after = breg.get_copy_request(&issuer, &seeded.record_id).await;
    let effect_count = after.revision_number() - seeded.revision_number();
    assert_eq!(
        effect_count, 1,
        "approved disposition must apply exactly 1 BReg mutation (rev 1 -> 2)"
    );
    assert_eq!(after.disposition, APPROVED_DISPOSITION);
    assert_eq!(
        after.release_status, NOT_RELEASED_STATUS,
        "register disposition must stay distinct from actual document release"
    );
    assert_eq!(after.proposed_copy, happy_tuple.proposed_copy);
    assert_eq!(after.document_id, happy_tuple.document_id);
    assert_eq!(after.version_id, happy_tuple.version_id);
    assert!(
        after.content_digest == happy_tuple.content_digest,
        "approved record must preserve exact copy contentDigest"
    );
    assert_eq!(after.grantee_subject, happy_tuple.grantee_subject);
    assert_eq!(after.grantee_kind, happy_tuple.grantee_kind);
    assert_eq!(after.internal_note, PRIVATE_CANARY);

    // Separately authorized custodian reads exact six-field approved projection.
    let (custody_client, _) = breg.client_for(
        &issuer,
        BREG_CUSTODY_CLIENT,
        BREG_CUSTODY_SUBJECT,
        BREG_CUSTODY_SCOPE,
    );
    let custody_read = custody_client
        .get_record(
            COPY_REQUEST_COLLECTION,
            &seeded.record_id,
            &BRegRecordOptions::default()
                .access_profile(BREG_CUSTODY_PROFILE)
                .expect("set copy-reader profile"),
        )
        .await
        .expect("copy-reader reads approved record");
    assert_eq!(custody_read.value.data.revision_id, "2");
    assert_eq!(
        custody_read
            .value
            .data
            .domain_data
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "documentId",
            "versionId",
            "contentDigest",
            "granteeSubject",
            "granteeKind",
            "disposition",
        ]),
        "copy-reader must expose only the exact six custody fields"
    );
    assert_eq!(
        custody_read.value.data.domain_data["disposition"],
        APPROVED_DISPOSITION
    );

    let obs = breg_proxy.observations();
    let commands = obs["commands"].as_array().expect("proxy commands array");
    assert_eq!(
        commands.len(),
        1,
        "proxy must observe exactly 1 disposition action POST, got {}",
        commands.len()
    );
    assert_eq!(commands[0]["responseStatus"].as_u64(), Some(200));
    assert!(
        commands[0]["key"]
            .as_str()
            .is_some_and(|key| !key.is_empty()),
        "disposition command must carry a non-empty Idempotency-Key"
    );
    assert_casework_decision_receipt(
        &casework,
        &task,
        ReviewRequestLifecycle::Approved,
        ReviewResultStatus::Approved,
        "approve",
    )
    .await;
    println!(
        "DISPOSITION_HAPPY_VERIFIED revBefore={} revAfter={} effectCount={} disposition={} releaseStatus={} proxyCommands={}",
        seeded.revision_number(),
        after.revision_number(),
        effect_count,
        after.disposition,
        after.release_status,
        commands.len()
    );

    drop(coordinator);
    drop(casework_proxy);
    drop(breg_proxy);
    drop(casework);
    drop(breg);
    issuer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built BReg, Casework, and Coordinator executables and disposable local PostgreSQL 18 databases"]
async fn refusal_causes_zero_breg_writes_and_intervening_edit_reversal_prevents_stale_write() {
    let (coordinator_db, _casework_db) = require_distinct_databases();
    let issuer = start_district_issuer().await;
    let breg = DispositionBreg::start(&issuer, &coordinator_db).await;
    let casework = start_casework(&issuer).await;

    let project = AuthoredDispositionProject::author_from_empty_project(
        casework.policy_for_office(CENTRAL_OFFICE_QUEUE),
        &breg.action_contracts_bytes(),
        &breg.submitted_event(),
    );
    let mut breg_proxy = LostResponse::observe_action_for_profile(
        &breg.base_url,
        COPY_APPROVAL_ACTION_ID,
        BREG_APPROVER_PROFILE,
    );
    let casework_proxy = CaseworkProxy::start(casework.origin.clone()).await;
    let spec = project.coordinator_spec(&breg_proxy.base_url, &casework_proxy.origin, &issuer);
    let coordinator = NativeCoordinator::start_packaged(
        &issuer,
        spec,
        project.package_dir.clone(),
        project.package_digest.clone(),
    )
    .await;
    coordinator.verify_pinned_package(&project.package_dir, &project.package_digest);
    breg.deliver_events_to(&coordinator);

    let refused_copy_digest = copy_bytes_digest(b"%PDF-1.4 extract to refuse");
    let stale_copy_digest = copy_bytes_digest(b"%PDF-1.4 extract stale v1");
    let refused_tuple = ReviewTuple {
        proposed_copy: "Extract to refuse",
        document_id: DOC_ID_V1,
        version_id: VERSION_ID_V1,
        content_digest: &refused_copy_digest,
        grantee_subject: "citizen-recipient-refused",
        grantee_kind: GRANTEE_KIND_HUMAN,
    };
    let stale_tuple = ReviewTuple {
        proposed_copy: "Certified extract v1",
        document_id: DOC_ID_V1,
        version_id: VERSION_ID_V1,
        content_digest: &stale_copy_digest,
        grantee_subject: "citizen-recipient-stale",
        grantee_kind: GRANTEE_KIND_HUMAN,
    };

    // Seed both records up front so both Casework waits overlap their real 30s
    // read floor with zero direct database edits.
    let seeded_refused = breg
        .seed_copy_request(&issuer, &refused_tuple, PRIVATE_CANARY, "seed-refused-1")
        .await;
    let seeded_stale = breg
        .seed_copy_request(&issuer, &stale_tuple, PRIVATE_CANARY, "seed-stale-1")
        .await;

    let run_refused = breg.started_run(&seeded_refused.record_id).await;
    let run_stale = breg.started_run(&seeded_stale.record_id).await;

    let task_refused = casework
        .wait_for_open_task_in_queue(
            CENTRAL_OFFICE_QUEUE,
            &seeded_refused.record_id,
            Duration::from_secs(20),
        )
        .await;
    let task_stale = casework
        .wait_for_open_task_in_queue(
            CENTRAL_OFFICE_QUEUE,
            &seeded_stale.record_id,
            Duration::from_secs(20),
        )
        .await;
    assert_casework_review_context(&casework, &task_refused, &seeded_refused, &refused_tuple).await;
    assert_casework_review_context(&casework, &task_stale, &seeded_stale, &stale_tuple).await;

    coordinator
        .wait_for_active_wait(run_refused, "wait-work-2", Duration::from_secs(20))
        .await;
    coordinator
        .wait_for_active_wait(run_stale, "wait-work-2", Duration::from_secs(20))
        .await;

    // Case A: Officer refuses in Casework.
    let claimed_refused = casework
        .claim(
            CENTRAL_OFFICE_QUEUE,
            task_refused.task_id,
            task_refused.revision,
            "claim-refused-1",
        )
        .await;
    casework
        .decide(
            CENTRAL_OFFICE_QUEUE,
            claimed_refused.task_id,
            claimed_refused.revision,
            "decide-refused-1",
            DecisionKind::Reject {
                outcome: "refuse".to_owned(),
                reason: Some("Copy request does not meet disclosure criteria.".to_owned()),
                public_reason: None,
                result: None,
            },
        )
        .await
        .expect("real Casework refusal succeeds");

    // Case B: Intervening edit THEN exact reversal back to original text/digest
    // advances BReg revision 1 -> 2 -> 3 before the officer approves rev 1.
    let mut edit_patch = Map::new();
    edit_patch.insert("proposedCopy".to_owned(), json!("Intermediate draft edit"));
    let edited = breg
        .patch_copy_request(&issuer, &seeded_stale.record_id, edit_patch, "stale-edit-2")
        .await;
    assert_eq!(edited.revision_number(), 2);
    assert_eq!(edited.proposed_copy, "Intermediate draft edit");

    let mut reverse_patch = Map::new();
    reverse_patch.insert("proposedCopy".to_owned(), json!("Certified extract v1"));
    let reversed = breg
        .patch_copy_request(
            &issuer,
            &seeded_stale.record_id,
            reverse_patch,
            "stale-reverse-3",
        )
        .await;
    assert_eq!(reversed.revision_number(), 3);
    assert_eq!(reversed.proposed_copy, seeded_stale.proposed_copy);
    assert_eq!(reversed.document_id, seeded_stale.document_id);
    assert_eq!(reversed.version_id, seeded_stale.version_id);
    assert_eq!(reversed.grantee_subject, seeded_stale.grantee_subject);
    assert_eq!(reversed.grantee_kind, seeded_stale.grantee_kind);
    assert!(
        reversed.fingerprint == seeded_stale.fingerprint,
        "reversed record must retain identical review content digest"
    );
    assert_eq!(reversed.disposition, INITIAL_DISPOSITION);
    assert_eq!(reversed.release_status, NOT_RELEASED_STATUS);

    let claimed_stale = casework
        .claim(
            CENTRAL_OFFICE_QUEUE,
            task_stale.task_id,
            task_stale.revision,
            "claim-stale-1",
        )
        .await;
    casework
        .decide(
            CENTRAL_OFFICE_QUEUE,
            claimed_stale.task_id,
            claimed_stale.revision,
            "decide-stale-1",
            DecisionKind::Approve {
                outcome: "approve".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("real Casework approval on rev 1 succeeds");

    // Wake both runs through the public operator API (zero direct DB edits).
    coordinator.check_now(run_refused, "wait-work-2").await;
    coordinator.check_now(run_stale, "wait-work-2").await;

    // Verify Case A (Refusal): finishes with end-2, 0 BReg writes.
    let status_refused = coordinator
        .wait_for_state(run_refused, "finished", Duration::from_secs(60))
        .await;
    let inspect_refused = coordinator.inspect(run_refused).await;
    assert_no_canary("refused status", &status_refused);
    assert_no_canary("refused inspect", &inspect_refused);
    assert_eq!(status_refused["outcome"], "end-2");
    assert_eq!(inspect_refused["followUp"]["office"], "intake");
    assert_eq!(inspect_refused["waits"], json!([]));

    let after_refused = breg
        .get_copy_request(&issuer, &seeded_refused.record_id)
        .await;
    assert_eq!(
        after_refused.revision_number(),
        1,
        "refused decision must cause 0 BReg writes"
    );
    assert_eq!(after_refused.disposition, INITIAL_DISPOSITION);
    assert_eq!(after_refused.release_status, NOT_RELEASED_STATUS);

    // Verify Case B (Intervening edit + reversal): Coordinator holds run in
    // `attention` with `target-conditions-mismatch` and never invokes BReg action.
    let status_stale = coordinator
        .wait_for_state(run_stale, "attention", Duration::from_secs(60))
        .await;
    let inspect_stale = coordinator.inspect(run_stale).await;
    assert_no_canary("stale status", &status_stale);
    assert_no_canary("stale inspect", &inspect_stale);
    assert_eq!(status_stale["step"].as_str(), Some("work-3"));
    assert_eq!(
        status_stale["failureCode"].as_str(),
        Some("target-conditions-mismatch"),
        "intervening edit+reversal must hold with target-conditions-mismatch"
    );
    assert!(status_stale["outcome"].is_null());

    let after_stale = breg
        .get_copy_request(&issuer, &seeded_stale.record_id)
        .await;
    assert_eq!(
        after_stale.revision_number(),
        3,
        "intervening edit+reversal must prevent any stale disposition write beyond rev 3"
    );
    assert_eq!(after_stale.disposition, INITIAL_DISPOSITION);
    assert_eq!(after_stale.release_status, NOT_RELEASED_STATUS);

    assert_casework_decision_receipt(
        &casework,
        &task_refused,
        ReviewRequestLifecycle::Rejected,
        ReviewResultStatus::Rejected,
        "refuse",
    )
    .await;
    assert_casework_decision_receipt(
        &casework,
        &task_stale,
        ReviewRequestLifecycle::Approved,
        ReviewResultStatus::Approved,
        "approve",
    )
    .await;

    let obs = breg_proxy.observations();
    let commands = obs["commands"].as_array().expect("proxy commands array");
    assert_eq!(
        commands.len(),
        0,
        "neither refusal nor intervening edit+reversal may dispatch a BReg disposition write, got {}",
        commands.len()
    );
    println!(
        "DISPOSITION_REFUSAL_AND_STALE_VERIFIED refusedRev={} staleRev={} staleFailure={} proxyCommands={}",
        after_refused.revision_number(),
        after_stale.revision_number(),
        status_stale["failureCode"].as_str().unwrap_or("<none>"),
        commands.len()
    );

    drop(coordinator);
    drop(casework_proxy);
    drop(breg_proxy);
    drop(casework);
    drop(breg);
    issuer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built BReg, Casework, and Coordinator executables and disposable local PostgreSQL 18 databases"]
async fn lost_response_and_coordinator_restart_recovers_exactly_once_with_same_command_identity() {
    let (coordinator_db, _casework_db) = require_distinct_databases();
    let issuer = start_district_issuer().await;
    let breg = DispositionBreg::start(&issuer, &coordinator_db).await;
    let casework = start_casework(&issuer).await;

    let project = AuthoredDispositionProject::author_from_empty_project(
        casework.policy_for_office(CENTRAL_OFFICE_QUEUE),
        &breg.action_contracts_bytes(),
        &breg.submitted_event(),
    );
    let mut breg_proxy = LostResponse::start_action_for_profile(
        &breg.base_url,
        COPY_APPROVAL_ACTION_ID,
        BREG_APPROVER_PROFILE,
    );
    let casework_proxy = CaseworkProxy::start(casework.origin.clone()).await;
    let spec = project.coordinator_spec(&breg_proxy.base_url, &casework_proxy.origin, &issuer);
    let mut coordinator = NativeCoordinator::start_packaged(
        &issuer,
        spec,
        project.package_dir.clone(),
        project.package_digest.clone(),
    )
    .await;
    coordinator.verify_pinned_package(&project.package_dir, &project.package_digest);
    breg.deliver_events_to(&coordinator);

    let recovery_copy_digest = copy_bytes_digest(b"%PDF-1.4 recovery extract v1");
    let recovery_tuple = ReviewTuple {
        proposed_copy: "Certified extract v1",
        document_id: DOC_ID_V1,
        version_id: VERSION_ID_V1,
        content_digest: &recovery_copy_digest,
        grantee_subject: "citizen-recipient-recovery",
        grantee_kind: GRANTEE_KIND_HUMAN,
    };
    let seeded = breg
        .seed_copy_request(&issuer, &recovery_tuple, PRIVATE_CANARY, "seed-recovery-1")
        .await;
    assert_eq!(seeded.revision_number(), 1);

    let run = breg.started_run(&seeded.record_id).await;

    let task = casework
        .wait_for_open_task_in_queue(
            CENTRAL_OFFICE_QUEUE,
            &seeded.record_id,
            Duration::from_secs(20),
        )
        .await;
    assert_casework_review_context(&casework, &task, &seeded, &recovery_tuple).await;
    coordinator
        .wait_for_active_wait(run, "wait-work-2", Duration::from_secs(20))
        .await;

    let claimed = casework
        .claim(
            CENTRAL_OFFICE_QUEUE,
            task.task_id,
            task.revision,
            "claim-recovery-1",
        )
        .await;
    casework
        .decide(
            CENTRAL_OFFICE_QUEUE,
            claimed.task_id,
            claimed.revision,
            "decide-recovery-1",
            DecisionKind::Approve {
                outcome: "approve".to_owned(),
                public_reason: None,
            },
        )
        .await
        .expect("real Casework approval succeeds");

    coordinator.check_now(run, "wait-work-2").await;

    // First disposition POST commits at BReg (200 OK), then the proxy drops the
    // response -> Coordinator stops in `attention` with `uncertain == true`.
    let attention = coordinator
        .wait_for_state(run, "attention", Duration::from_secs(60))
        .await;
    assert_eq!(attention["step"].as_str(), Some("work-3"));
    assert_eq!(attention["uncertain"], json!(true));
    let workflow_revision_before_restart = attention["workflowRevision"]
        .as_str()
        .filter(|rev| !rev.is_empty())
        .expect("run status must expose non-empty workflowRevision before restart")
        .to_owned();

    let committed_before_restart = breg.get_copy_request(&issuer, &seeded.record_id).await;
    assert_eq!(
        committed_before_restart.revision_number(),
        2,
        "BReg must have committed the disposition before response loss"
    );
    assert_eq!(committed_before_restart.disposition, APPROVED_DISPOSITION);
    assert_eq!(committed_before_restart.release_status, NOT_RELEASED_STATUS);

    let before_restart_obs = breg_proxy.observations();
    let before_commands = before_restart_obs["commands"]
        .as_array()
        .expect("commands array before restart");
    assert_eq!(
        before_commands.len(),
        1,
        "no implicit client retry before operator recovery, got {}",
        before_commands.len()
    );
    assert_eq!(before_commands[0]["responseStatus"].as_u64(), Some(200));
    let first_key = before_commands[0]["key"]
        .as_str()
        .filter(|key| !key.is_empty())
        .expect("first command must carry a non-empty Idempotency-Key")
        .to_owned();
    let first_body_hash = before_commands[0]["bodyHash"]
        .as_str()
        .filter(|hash| !hash.is_empty())
        .expect("first command must carry a non-empty bodyHash")
        .to_owned();

    // Real Coordinator OS process crash and restart against the exact same
    // pinned authored package directory and digest.
    coordinator.stop_process();
    tokio::time::sleep(Duration::from_secs(1)).await;
    coordinator.restart_process().await;
    coordinator.verify_pinned_package(&project.package_dir, &project.package_digest);

    let after_restart = coordinator.status(run).await;
    assert_eq!(after_restart["state"].as_str(), Some("attention"));
    assert_eq!(after_restart["step"].as_str(), Some("work-3"));
    assert_eq!(after_restart["uncertain"], json!(true));
    assert!(
        after_restart["workflowRevision"].as_str()
            == Some(workflow_revision_before_restart.as_str()),
        "restarted Coordinator must keep the exact same workflowRevision"
    );
    assert_eq!(
        breg_proxy.observations()["commands"]
            .as_array()
            .expect("commands after restart")
            .len(),
        1,
        "restart must not automatically replay an uncertain mutation"
    );

    // Operator explicitly recovers with `retry-same` over public HTTP API.
    coordinator
        .retry_same(run, "response-lost", "DISP-RECOVERY-1")
        .await;

    let finished = coordinator
        .wait_for_state(run, "finished", Duration::from_secs(30))
        .await;
    let inspect = coordinator.inspect(run).await;
    assert_no_canary("recovered status", &finished);
    assert_no_canary("recovered inspect", &inspect);
    assert_eq!(finished["outcome"], "end-1");
    assert!(
        finished["workflowRevision"].as_str() == Some(workflow_revision_before_restart.as_str()),
        "recovered run must finish on the exact same workflowRevision"
    );
    assert_eq!(inspect["followUp"]["office"], "intake");
    assert_eq!(inspect["waits"], json!([]));

    let after_recovery = breg.get_copy_request(&issuer, &seeded.record_id).await;
    let effect_count = after_recovery.revision_number() - seeded.revision_number();
    assert_eq!(
        effect_count, 1,
        "lost response + Coordinator restart + retry-same must produce exactly 1 logical change at BReg"
    );
    assert_eq!(after_recovery.disposition, APPROVED_DISPOSITION);
    assert_eq!(
        after_recovery.release_status, NOT_RELEASED_STATUS,
        "recovered disposition must remain distinct from actual document release"
    );

    let after_obs = breg_proxy.observations();
    let commands = after_obs["commands"]
        .as_array()
        .expect("commands array after recovery");
    assert_eq!(
        commands.len(),
        2,
        "expected exactly 2 POSTs (initial lost reply + exact replay), got {}",
        commands.len()
    );
    assert!(
        commands[1]["key"].as_str() == Some(first_key.as_str()),
        "recovery must reuse the exact same Idempotency-Key"
    );
    assert!(
        commands[1]["bodyHash"].as_str() == Some(first_body_hash.as_str()),
        "recovery must send the exact same frozen prepared body and preconditions"
    );
    assert_eq!(commands[1]["responseStatus"].as_u64(), Some(200));

    let target_conditions_path = format!(
        "/v1/actions/{COPY_APPROVAL_ACTION_ID}/target-conditions?accessProfile={BREG_APPROVER_PROFILE}"
    );
    let target_conditions_calls = after_obs["requests"]
        .as_array()
        .expect("requests array")
        .iter()
        .filter(|req| req["path"].as_str() == Some(target_conditions_path.as_str()))
        .count();
    assert_eq!(
        target_conditions_calls, 1,
        "recovery must never fetch replacement target-conditions, got {target_conditions_calls}"
    );
    coordinator.verify_pinned_package(&project.package_dir, &project.package_digest);
    assert_casework_decision_receipt(
        &casework,
        &task,
        ReviewRequestLifecycle::Approved,
        ReviewResultStatus::Approved,
        "approve",
    )
    .await;

    println!(
        "DISPOSITION_RECOVERY_VERIFIED revBefore={} revAfter={} effectCount={} proxyCommands={} sameKeyMatched=true sameBodyHashMatched=true targetConditionCalls={} disposition={} releaseStatus={}",
        seeded.revision_number(),
        after_recovery.revision_number(),
        effect_count,
        commands.len(),
        target_conditions_calls,
        after_recovery.disposition,
        after_recovery.release_status
    );

    drop(coordinator);
    drop(casework_proxy);
    drop(breg_proxy);
    drop(casework);
    drop(breg);
    issuer.stop().await;
}

/// An approval that arrives through the withdrawal changes the register like one
/// read at the wait: once, under the condition of the version that the office
/// saw. A withdrawal that came first changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built BReg, Casework, and Coordinator executables and disposable local PostgreSQL 18 databases"]
async fn an_approval_that_arrives_through_the_withdrawal_changes_the_register_once() {
    let (coordinator_db, _casework_db) = require_distinct_databases();
    let issuer = start_district_issuer().await;
    let breg = DispositionBreg::start(&issuer, &coordinator_db).await;
    let casework = start_casework(&issuer).await;
    let project = AuthoredDispositionProject::author_from_empty_project(
        casework.policy_for_office(CENTRAL_OFFICE_QUEUE),
        &breg.action_contracts_bytes(),
        &breg.submitted_event(),
    )
    .withdrawing_after(35);
    let mut breg_proxy = LostResponse::observe_action_for_profile(
        &breg.base_url,
        COPY_APPROVAL_ACTION_ID,
        BREG_APPROVER_PROFILE,
    );
    let casework_proxy = CaseworkProxy::start(casework.origin.clone()).await;
    let spec = project.coordinator_spec(&breg_proxy.base_url, &casework_proxy.origin, &issuer);
    let coordinator = NativeCoordinator::start_packaged(
        &issuer,
        spec,
        project.package_dir.clone(),
        project.package_digest.clone(),
    )
    .await;
    breg.deliver_events_to(&coordinator);

    let digest = copy_bytes_digest(b"%PDF-1.4 certified extract v1");
    for (name, approves, changes_after_the_approval) in [
        ("withdrawn", false, false),
        ("approved", true, false),
        ("changed", true, true),
    ] {
        let tuple = ReviewTuple {
            proposed_copy: "Certified extract v1",
            document_id: DOC_ID_V1,
            version_id: VERSION_ID_V1,
            content_digest: &digest,
            grantee_subject: "citizen-recipient-42",
            grantee_kind: GRANTEE_KIND_HUMAN,
        };
        let seeded = breg
            .seed_copy_request(&issuer, &tuple, PRIVATE_CANARY, &format!("seed-{name}"))
            .await;
        let run = breg.started_run(&seeded.record_id).await;
        let task = casework
            .wait_for_open_task_in_queue(
                CENTRAL_OFFICE_QUEUE,
                &seeded.record_id,
                Duration::from_secs(20),
            )
            .await;
        casework_proxy.hold_withdrawal(task.request_id);
        casework_proxy
            .wait_for_held_withdrawal(Duration::from_secs(60))
            .await;
        // The withdrawal has left Coordinator. Casework has not seen it.
        let sent_before = breg_proxy.observations()["commands"]
            .as_array()
            .unwrap()
            .len();
        if approves {
            let claimed = casework
                .claim(
                    CENTRAL_OFFICE_QUEUE,
                    task.task_id,
                    task.revision,
                    &format!("claim-{name}"),
                )
                .await;
            casework
                .decide(
                    CENTRAL_OFFICE_QUEUE,
                    claimed.task_id,
                    claimed.revision,
                    &format!("decide-{name}"),
                    DecisionKind::Approve {
                        outcome: "approve".to_owned(),
                        public_reason: None,
                    },
                )
                .await
                .expect("the office approves before the withdrawal arrives");
        }
        if changes_after_the_approval {
            let edit = Map::from_iter([("proposedCopy".to_owned(), json!("Another copy"))]);
            breg.patch_copy_request(&issuer, &seeded.record_id, edit, "edit-changed")
                .await;
        }
        let before = breg.get_copy_request(&issuer, &seeded.record_id).await;
        casework_proxy.release_withdrawal();

        let expected = if changes_after_the_approval {
            "attention"
        } else {
            "finished"
        };
        let status = coordinator
            .wait_for_state(run, expected, Duration::from_secs(60))
            .await;
        let after = breg.get_copy_request(&issuer, &seeded.record_id).await;
        let sent = breg_proxy.observations()["commands"]
            .as_array()
            .unwrap()
            .len()
            - sent_before;
        let written = after.revision_number() - before.revision_number();
        println!("REGISTER_AFTER_WITHDRAWAL {name}: state={expected} outcome={} commands={sent} written={written}", status["outcome"]);
        let inspect = coordinator.inspect(run).await;
        assert_no_canary(name, &inspect);
        if !approves {
            assert_eq!(status["outcome"], "end-6");
            assert_eq!((sent, written), (0, 0));
            assert_eq!(after.disposition, INITIAL_DISPOSITION);
            let request = casework.review_request(task.request_id).await;
            assert_eq!(request.lifecycle, ReviewRequestLifecycle::Cancelled);
            continue;
        }
        assert_casework_decision_receipt(
            &casework,
            &task,
            ReviewRequestLifecycle::Approved,
            ReviewResultStatus::Approved,
            "approve",
        )
        .await;
        if changes_after_the_approval {
            assert_eq!(status["step"], "work-3");
            assert_eq!(status["failureCode"], "target-conditions-mismatch");
            assert_eq!((sent, written), (0, 0), "the office saw another version");
            assert_eq!(after.disposition, INITIAL_DISPOSITION);
        } else {
            assert_eq!(status["outcome"], "end-1");
            assert_eq!((sent, written), (1, 1));
            assert_eq!(after.disposition, APPROVED_DISPOSITION);
        }
    }

    drop(coordinator);
    drop(casework_proxy);
    drop(breg_proxy);
    drop(casework);
    drop(breg);
    issuer.stop().await;
}

/// The officer decides while the withdrawal is on its way to Casework.
async fn decide_first(casework: &NativeCasework, task: &ReviewTask, decision: DecisionKind) {
    let key = task.task_id;
    let claimed = casework
        .claim(
            CENTRAL_OFFICE_QUEUE,
            key,
            task.revision,
            &format!("claim-{key}"),
        )
        .await;
    casework
        .decide(
            CENTRAL_OFFICE_QUEUE,
            claimed.task_id,
            claimed.revision,
            &format!("decide-{key}"),
            decision,
        )
        .await
        .expect("the office decides before the withdrawal arrives");
}

/// The office asks for a correction and then decides on the new version. Both
/// answers come after the time limit and before the withdrawal. The register
/// changes once, under the condition of the version of the second visit, and
/// not at all if that version changed or the second withdrawal came first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built BReg, Casework, and Coordinator executables and disposable local PostgreSQL 18 databases"]
async fn an_approval_after_a_correction_changes_the_register_once() {
    let (coordinator_db, _casework_db) = require_distinct_databases();
    let issuer = start_district_issuer().await;
    let breg = DispositionBreg::start(&issuer, &coordinator_db).await;
    let casework = start_casework(&issuer).await;
    let project = AuthoredDispositionProject::author_from_empty_project(
        casework.policy_for_office(CENTRAL_OFFICE_QUEUE),
        &breg.action_contracts_bytes(),
        &breg.submitted_event(),
    )
    .withdrawing_after(35)
    .accepting_corrections();
    let mut breg_proxy = LostResponse::observe_action_for_profile(
        &breg.base_url,
        COPY_APPROVAL_ACTION_ID,
        BREG_APPROVER_PROFILE,
    );
    let casework_proxy = CaseworkProxy::start(casework.origin.clone()).await;
    let spec = project.coordinator_spec(&breg_proxy.base_url, &casework_proxy.origin, &issuer);
    let coordinator = NativeCoordinator::start_packaged(
        &issuer,
        spec,
        project.package_dir.clone(),
        project.package_digest.clone(),
    )
    .await;
    breg.deliver_events_to(&coordinator);

    let digests = [b"%PDF-1.4 first".as_slice(), b"%PDF-1.4 corrected"].map(copy_bytes_digest);
    let first = ReviewTuple {
        proposed_copy: "Certified extract",
        document_id: DOC_ID_V1,
        version_id: VERSION_ID_V1,
        content_digest: &digests[0],
        grantee_subject: "citizen-recipient-42",
        grantee_kind: GRANTEE_KIND_HUMAN,
    };
    let corrected = ReviewTuple {
        proposed_copy: "Corrected extract",
        version_id: VERSION_ID_V2,
        content_digest: &digests[1],
        ..first
    };
    for name in ["approved", "changed", "withdrawn"] {
        let seeded = breg
            .seed_copy_request(&issuer, &first, PRIVATE_CANARY, &format!("seed-{name}"))
            .await;
        let run = breg.started_run(&seeded.record_id).await;
        let mut sent = || {
            let observed = breg_proxy.observations();
            observed["commands"].as_array().unwrap().len()
        };
        let sent_before = sent();
        let held = async |version: &CopyRequestSnapshot| {
            let task = casework
                .wait_for_open_task_for_version(
                    CENTRAL_OFFICE_QUEUE,
                    &version.record_id,
                    &version.revision_id,
                    Duration::from_secs(90),
                )
                .await;
            casework_proxy.hold_withdrawal(task.request_id);
            casework_proxy
                .wait_for_held_withdrawal(Duration::from_secs(60))
                .await;
            task
        };

        let task = held(&seeded).await;
        let changes = DecisionKind::ChangesRequested {
            outcome: "amend".to_owned(),
            reason: Some("The extract has an error.".to_owned()),
            public_reason: None,
            result: None,
        };
        decide_first(&casework, &task, changes).await;
        let submitted_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let edit = Map::from_iter([
            ("proposedCopy".to_owned(), json!(corrected.proposed_copy)),
            ("versionId".to_owned(), json!(corrected.version_id)),
            ("contentDigest".to_owned(), json!(corrected.content_digest)),
            (
                "fingerprint".to_owned(),
                json!(review_content_digest(&corrected)),
            ),
            ("submittedAt".to_owned(), json!(submitted_at)),
        ]);
        let second = breg
            .patch_copy_request(&issuer, &seeded.record_id, edit, &format!("correct-{name}"))
            .await;
        casework_proxy.release_withdrawal();

        let again = held(&second).await;
        assert_ne!(again.request_id, task.request_id);
        assert_eq!(sent(), sent_before, "nothing is written before a decision");
        if name != "withdrawn" {
            let approve = DecisionKind::Approve {
                outcome: "approve".to_owned(),
                public_reason: None,
            };
            decide_first(&casework, &again, approve).await;
        }
        if name == "changed" {
            let edit = Map::from_iter([("proposedCopy".to_owned(), json!("Another copy"))]);
            breg.patch_copy_request(&issuer, &seeded.record_id, edit, "edit-changed")
                .await;
        }
        let before = breg.get_copy_request(&issuer, &seeded.record_id).await;
        casework_proxy.release_withdrawal();

        let expected = match name {
            "changed" => "attention",
            _ => "finished",
        };
        let status = coordinator
            .wait_for_state(run, expected, Duration::from_secs(60))
            .await;
        let after = breg.get_copy_request(&issuer, &seeded.record_id).await;
        let commands = sent() - sent_before;
        let written = after.revision_number() - before.revision_number();
        println!("REGISTER_AFTER_CORRECTION {name}: state={expected} outcome={} commands={commands} written={written}", status["outcome"]);
        assert_no_canary(name, &coordinator.inspect(run).await);
        let old = casework.review_request(task.request_id).await;
        assert_eq!(old.lifecycle, ReviewRequestLifecycle::ChangesRequested);
        let latest = casework.review_request(again.request_id).await;
        match name {
            "approved" => {
                assert_eq!(status["outcome"], "end-1");
                assert_eq!((commands, written), (1, 1));
                assert_eq!(after.disposition, APPROVED_DISPOSITION);
                assert_eq!(after.version_id, VERSION_ID_V2);
                assert_eq!(latest.lifecycle, ReviewRequestLifecycle::Approved);
            }
            "changed" => {
                assert_eq!(status["step"], "work-3");
                assert_eq!(status["failureCode"], "target-conditions-mismatch");
                assert_eq!((commands, written), (0, 0));
                assert_eq!(after.disposition, INITIAL_DISPOSITION);
            }
            _ => {
                assert_eq!(status["outcome"], "end-6");
                assert_eq!((commands, written), (0, 0));
                assert_eq!(after.disposition, INITIAL_DISPOSITION);
                assert_eq!(latest.lifecycle, ReviewRequestLifecycle::Cancelled);
            }
        }
    }

    drop(coordinator);
    drop(casework_proxy);
    drop(breg_proxy);
    drop(casework);
    drop(breg);
    issuer.stop().await;
}

async fn assert_http_profile_not_authorized(label: &str, response: reqwest::Response) {
    assert_eq!(
        response.status(),
        reqwest::StatusCode::FORBIDDEN,
        "{label}: expected HTTP 403 Forbidden, got HTTP {}",
        response.status()
    );
    let body = response
        .bytes()
        .await
        .expect("read BReg Problem response bytes");
    let problem: Value =
        serde_json::from_slice(&body).expect("BReg 403 refusal must return Problem JSON");
    assert_eq!(
        problem["code"].as_str(),
        Some("profile.not-authorized"),
        "{label}: expected problem code profile.not-authorized, got {:?}",
        problem["code"].as_str()
    );
}

fn validate_patch_wire_body(body: &[u8]) -> Result<(), &'static str> {
    let typed = BRegPatchRequest::builder()
        .replace("disposition", json!(APPROVED_DISPOSITION))
        .map_err(|_| "typed patch builder failed")?
        .build()
        .map_err(|_| "typed patch build failed")?;
    if typed.operation_count() != 1 || body.len() != typed.body_len() {
        return Err("patch wire bytes must match typed BRegPatchRequest length");
    }
    let parsed: Value = serde_json::from_slice(body).map_err(|_| "patch body must be JSON")?;
    let ops = parsed.as_array().ok_or("patch body must be a JSON array")?;
    if ops.len() != 1 {
        return Err("patch body must contain exactly one operation");
    }
    let op = ops[0].as_object().ok_or("patch op must be a JSON object")?;
    if op.len() != 3
        || op.get("op").and_then(Value::as_str) != Some("replace")
        || op.get("path").and_then(Value::as_str) != Some("/data/disposition")
        || op.get("value").and_then(Value::as_str) != Some(APPROVED_DISPOSITION)
    {
        return Err("patch op must replace /data/disposition with approved");
    }
    Ok(())
}

fn disposition_replace_patch_wire_bytes() -> Vec<u8> {
    let bytes = serde_json::to_vec(&json!([{
        "op": "replace",
        "path": "/data/disposition",
        "value": APPROVED_DISPOSITION,
    }]))
    .expect("serialize RFC 6902 JSON Patch");
    assert_eq!(
        validate_patch_wire_body(&bytes),
        Ok(()),
        "denied PATCH body must satisfy typed BRegPatchRequest contract before HTTP"
    );
    bytes
}

fn validate_action_wire_body(
    body: &[u8],
    expected_record_id: &str,
    expected_input_keys: &[&str],
) -> Result<(), &'static str> {
    let parsed: Value = serde_json::from_slice(body).map_err(|_| "action body must be JSON")?;
    let root = parsed
        .as_object()
        .ok_or("action body must be a JSON object")?;
    let root_keys: BTreeSet<&str> = root.keys().map(String::as_str).collect();
    if root_keys != BTreeSet::from(["input", "preconditions"]) {
        return Err("action body must carry exact input and preconditions members");
    }
    let input = root
        .get("input")
        .and_then(Value::as_object)
        .ok_or("action input must be a JSON object")?;
    let input_keys: BTreeSet<&str> = input.keys().map(String::as_str).collect();
    let expected_keys: BTreeSet<&str> = expected_input_keys.iter().copied().collect();
    if input_keys != expected_keys {
        return Err("action input keys must match declared action inputs");
    }
    if input.get("requestId").and_then(Value::as_str) != Some(expected_record_id) {
        return Err("action input.requestId must match target recordId");
    }
    let preconditions = root
        .get("preconditions")
        .and_then(Value::as_object)
        .ok_or("action preconditions must be a JSON object")?;
    if preconditions.len() != 1 {
        return Err("action preconditions must target only requestId");
    }
    let if_match = preconditions
        .get("requestId")
        .and_then(Value::as_object)
        .filter(|entry| entry.len() == 1)
        .and_then(|entry| entry.get("ifMatch"))
        .and_then(Value::as_str)
        .ok_or("action preconditions.requestId.ifMatch must be a string")?;
    if if_match.is_empty() {
        return Err("action preconditions.requestId.ifMatch must be non-empty");
    }
    Ok(())
}

/// Extract the exact wire JSON bytes produced by a valid typed
/// `BRegActionInvocationRequest` (via public `BaseRegistryClient::prepare_action`)
/// and verify its input and `requestId` precondition shape before any HTTP call.
fn prepared_action_wire_body(
    client: &BaseRegistryClient,
    action: &BRegActionBinding,
    request: &BRegActionInvocationRequest,
    expected_record_id: &str,
    expected_input_keys: &[&str],
    prepare_key: &str,
) -> Vec<u8> {
    let key = BRegIdempotencyKey::parse(prepare_key).expect("parse prepare_action idempotency key");
    let prepared = client
        .prepare_action(action, request, &key)
        .expect("prepare typed BReg action invocation");
    let evidence: Value =
        serde_json::from_slice(prepared.as_bytes()).expect("parse BRegPreparedAction JSON");
    let wire_bytes = evidence["body"]
        .as_str()
        .expect("BRegPreparedAction carries serialized wire body")
        .as_bytes()
        .to_vec();
    assert_eq!(
        wire_bytes.len(),
        request.body_len(),
        "prepared wire body length must match typed BRegActionInvocationRequest"
    );
    assert_eq!(
        validate_action_wire_body(&wire_bytes, expected_record_id, expected_input_keys),
        Ok(()),
        "denied action body must satisfy typed BRegActionInvocationRequest contract before HTTP"
    );
    wire_bytes
}

async fn assert_conformant_patch_not_authorized(
    base_url: &str,
    profile: &str,
    token: &str,
    record_id: &str,
    caller_etag: &str,
    idempotency_key: &str,
) {
    let wire_body = disposition_replace_patch_wire_bytes();
    let response = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .expect("loopback HTTP client")
        .patch(format!(
            "{base_url}/v1/records/{COPY_REQUEST_COLLECTION}/{record_id}?accessProfile={profile}"
        ))
        .bearer_auth(token)
        .header("content-type", "application/json-patch+json")
        .header("if-match", caller_etag)
        .header("idempotency-key", idempotency_key)
        .body(wire_body)
        .send()
        .await
        .expect("send conformant RFC 6902 JSON Patch");
    assert_http_profile_not_authorized(&format!("{profile} conformant JSON Patch"), response).await;
}

async fn assert_action_not_authorized(
    base_url: &str,
    action_id: &str,
    profile: &str,
    token: &str,
    wire_body: &[u8],
    idempotency_key: &str,
) {
    let response = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .expect("loopback HTTP client")
        .post(format!(
            "{base_url}/v1/actions/{action_id}?accessProfile={profile}"
        ))
        .bearer_auth(token)
        .header("content-type", "application/json")
        .header("idempotency-key", idempotency_key)
        .body(wire_body.to_vec())
        .send()
        .await
        .expect("send unauthorized action invocation");
    assert_http_profile_not_authorized(&format!("{profile} invoke {action_id}"), response).await;
}

fn verify_and_optionally_export_copy_reader_openapi(openapi_bytes: &[u8], record_id: &str) {
    let text = std::str::from_utf8(openapi_bytes).expect("copy-reader OpenAPI must be UTF-8");
    assert!(
        !text.contains("127.0.0.1"),
        "copy-reader OpenAPI must not embed loopback runtime URLs"
    );
    assert!(
        !text.contains(PRIVATE_CANARY),
        "copy-reader OpenAPI must not contain private canary data"
    );
    assert!(
        !text.contains(record_id),
        "copy-reader OpenAPI must not contain live record identifiers"
    );
    let doc: Value = serde_json::from_slice(openapi_bytes).expect("parse copy-reader OpenAPI JSON");
    assert_eq!(doc["openapi"].as_str(), Some("3.1.0"));
    let record_path = format!("/v1/records/{COPY_REQUEST_COLLECTION}/{{record_id}}");
    let record_item = doc["paths"][&record_path]
        .as_object()
        .expect("copy-reader OpenAPI must expose copy-requests GET path");
    assert_eq!(
        record_item
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["get"]),
        "copy-reader OpenAPI record route must allow GET only"
    );
    assert_eq!(
        record_item["get"]["operationId"].as_str(),
        Some("records.copy-request.get")
    );
    for forbidden_path in [
        format!("/v1/records/{COPY_REQUEST_COLLECTION}"),
        format!("/v1/actions/{COPY_APPROVAL_ACTION_ID}"),
        format!("/v1/actions/{COPY_REVISE_ACTION_ID}"),
    ] {
        assert!(
            doc["paths"].get(&forbidden_path).is_none(),
            "copy-reader OpenAPI must omit unauthorized path {forbidden_path}"
        );
    }
    let schema_props = doc["components"]["schemas"][COPY_REQUEST_RECORD_TYPE]["properties"]
        .as_object()
        .expect("copy-reader OpenAPI must include copy-request schema properties");
    assert_eq!(
        schema_props
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "documentId",
            "versionId",
            "contentDigest",
            "granteeSubject",
            "granteeKind",
            "disposition",
        ]),
        "copy-reader OpenAPI schema must expose only the exact six custody fields"
    );
    if let Some(export_path) = std::env::var_os("COORDINATOR_EXPORT_COPY_READER_OPENAPI_PATH") {
        let export_path = std::path::PathBuf::from(export_path);
        if let Some(parent) = export_path.parent() {
            std::fs::create_dir_all(parent).expect("create copy-reader OpenAPI export directory");
        }
        let formatted =
            serde_json::to_vec_pretty(&doc).expect("format copy-reader OpenAPI document");
        std::fs::write(&export_path, formatted).expect("write verified copy-reader OpenAPI");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires built BReg executables and disposable local PostgreSQL 18 database"]
async fn breg_profile_boundaries_isolate_setup_approval_custody_and_corrections() {
    let (coordinator_db, _casework_db) = require_distinct_databases();
    let issuer = start_district_issuer().await;
    let breg = DispositionBreg::start(&issuer, &coordinator_db).await;

    let content_digest_v1 = copy_bytes_digest(b"%PDF-1.4 v1");
    let content_digest_v2 = copy_bytes_digest(b"%PDF-1.4 v2");
    let tuple_v1 = ReviewTuple {
        proposed_copy: "Certified civil extract (copy 1)",
        document_id: DOC_ID_V1,
        version_id: VERSION_ID_V1,
        content_digest: &content_digest_v1,
        grantee_subject: "citizen-recipient-42",
        grantee_kind: GRANTEE_KIND_HUMAN,
    };
    let tuple_v2 = ReviewTuple {
        version_id: VERSION_ID_V2,
        content_digest: &content_digest_v2,
        ..tuple_v1
    };

    // Separate canonical review-tuple fingerprint binds representation,
    // recipient, document/version, and content digest, and stays distinct from
    // the raw copy contentDigest.
    let review_fp_v1 = review_content_digest(&tuple_v1);
    let review_fp_v2 = review_content_digest(&tuple_v2);
    assert!(
        review_fp_v1 != content_digest_v1,
        "review fingerprint must stay distinct from copy contentDigest"
    );
    assert!(
        review_fp_v1 != review_fp_v2,
        "changing approved copy version/contentDigest must change review fingerprint"
    );

    // 1. Setup writer: separate profile that can create/patch submitted records
    //    only, cannot mark a record approved, and cannot invoke approval action.
    let (setup_client, setup_token) = breg.client_for(
        &issuer,
        BREG_SEED_CLIENT,
        CASEWORK_PRODUCER_SUBJECT,
        BREG_SETUP_SCOPE,
    );
    let setup_meta = setup_client
        .registry_contract(Some(BREG_SETUP_PROFILE))
        .await
        .expect("setup-writer must resolve its dedicated BReg access profile")
        .value;
    let BRegDirectWrite::Create(setup_create) = setup_meta
        .select_direct_write(
            &format!("records.{COPY_REQUEST_RECORD_TYPE}.create"),
            BREG_SETUP_PROFILE,
        )
        .expect("setup-writer must have create permission")
    else {
        panic!("expected Create binding for setup-writer");
    };
    let BRegDirectWrite::Patch(setup_patch) = setup_meta
        .select_direct_write(
            &format!("records.{COPY_REQUEST_RECORD_TYPE}.patch"),
            BREG_SETUP_PROFILE,
        )
        .expect("setup-writer must have patch permission")
    else {
        panic!("expected Patch binding for setup-writer");
    };
    assert_eq!(
        setup_meta
            .select_action(COPY_APPROVAL_ACTION_ID, BREG_SETUP_PROFILE)
            .expect_err("setup-writer must not hold invoke permission on record-copy-approval")
            .kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );

    let make_row = |disposition: &str| {
        json!({
            "owner": CASEWORK_PRODUCER_SUBJECT,
            "proposedCopy": tuple_v1.proposed_copy,
            "documentId": tuple_v1.document_id,
            "versionId": tuple_v1.version_id,
            "contentDigest": tuple_v1.content_digest,
            "granteeSubject": tuple_v1.grantee_subject,
            "granteeKind": tuple_v1.grantee_kind,
            "fingerprint": review_fp_v1,
            "internalNote": PRIVATE_CANARY,
            "disposition": disposition,
            "releaseStatus": NOT_RELEASED_STATUS,
        })
        .as_object()
        .expect("row object")
        .clone()
    };

    let _ = expect_breg_problem(
        "setup-writer forged-approved create",
        setup_client
            .create_record(
                &setup_create,
                &BRegCreateRequest::new(make_row(APPROVED_DISPOSITION))
                    .expect("build forged-approved create request"),
                &BRegIdempotencyKey::parse("boundary-forged-create").expect("valid key"),
                BRegRecordFormat::Json,
            )
            .await,
        403,
        BRegProblemCode::WriteOutsideBoundary,
    );

    let created = setup_client
        .create_record(
            &setup_create,
            &BRegCreateRequest::new(make_row(INITIAL_DISPOSITION)).expect("build submitted create"),
            &BRegIdempotencyKey::parse("boundary-seed-submitted").expect("valid key"),
            BRegRecordFormat::Json,
        )
        .await
        .expect("setup-writer creates submitted copy-request");
    let record_id = created.value.data.record_id;
    let record_uuid = record_id.parse().expect("record UUID");
    let etag_v1 = created
        .metadata
        .etag()
        .expect("created record carries ETag");
    assert_eq!(created.value.data.revision_id, "1");

    let forged_patch = BRegPatchRequest::builder()
        .replace("disposition", json!(APPROVED_DISPOSITION))
        .expect("build forged patch")
        .build()
        .expect("finalize forged patch");
    let _ = expect_breg_problem(
        "setup-writer forged-approved patch",
        setup_client
            .patch_record(
                &setup_patch,
                record_uuid,
                etag_v1,
                &forged_patch,
                &BRegIdempotencyKey::parse("boundary-forged-patch").expect("valid key"),
                BRegRecordFormat::Json,
            )
            .await,
        403,
        BRegProblemCode::WriteOutsideBoundary,
    );
    let after_forged_patch = breg.get_copy_request(&issuer, &record_id).await;
    assert_eq!(after_forged_patch.revision_number(), 1);
    assert_eq!(after_forged_patch.disposition, INITIAL_DISPOSITION);

    // 2. Coordinator approver: can read review tuple and invoke the fixed
    //    approval action, cannot directly create/patch or set disclosure scope.
    let (approver_client, approver_token) = breg.client_for(
        &issuer,
        CASEWORK_PRODUCER_CLIENT,
        CASEWORK_PRODUCER_SUBJECT,
        BREG_APPROVER_SCOPE,
    );
    let approver_meta = approver_client
        .registry_contract(Some(BREG_APPROVER_PROFILE))
        .await
        .expect("coordinator-approver must resolve its dedicated BReg access profile")
        .value;
    assert_eq!(
        approver_meta
            .select_direct_write(
                &format!("records.{COPY_REQUEST_RECORD_TYPE}.create"),
                BREG_APPROVER_PROFILE,
            )
            .expect_err("coordinator-approver must have no direct create permission")
            .kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );
    assert_eq!(
        approver_meta
            .select_direct_write(
                &format!("records.{COPY_REQUEST_RECORD_TYPE}.patch"),
                BREG_APPROVER_PROFILE,
            )
            .expect_err("coordinator-approver must have no direct patch permission")
            .kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );
    assert_eq!(
        approver_meta
            .select_action(COPY_REVISE_ACTION_ID, BREG_APPROVER_PROFILE)
            .expect_err("coordinator-approver must not hold revise-copy-request")
            .kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );

    let exported: Value = serde_json::from_slice(&breg.action_contracts_bytes())
        .expect("parse real bregctl action-contracts.json");
    let approval_contract = exported["actions"]
        .as_array()
        .and_then(|actions| actions.iter().find(|a| a["id"] == COPY_APPROVAL_ACTION_ID))
        .expect("bregctl export carries record-copy-approval");
    let approval_input_props = approval_contract["input"]["properties"]["input"]["properties"]
        .as_object()
        .expect("approval action input properties");
    assert_eq!(
        approval_input_props
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["requestId"]),
        "record-copy-approval must accept only requestId (no disclosure scope or disposition inputs)"
    );

    let approver_read = approver_client
        .get_record(
            COPY_REQUEST_COLLECTION,
            &record_id,
            &BRegRecordOptions::default()
                .access_profile(BREG_APPROVER_PROFILE)
                .expect("set coordinator-approver profile"),
        )
        .await
        .expect("coordinator-approver reads review tuple");
    let approver_etag_v1 = approver_read
        .metadata
        .etag()
        .expect("coordinator-approver read carries its own current ETag");
    let approver_domain = &approver_read.value.data.domain_data;
    assert_eq!(approver_domain["proposedCopy"], tuple_v1.proposed_copy);
    assert_eq!(approver_domain["documentId"], tuple_v1.document_id);
    assert_eq!(approver_domain["versionId"], tuple_v1.version_id);
    assert!(
        approver_domain["contentDigest"].as_str() == Some(content_digest_v1.as_str()),
        "coordinator-approver must read exact approved copy contentDigest"
    );
    assert_eq!(approver_domain["granteeSubject"], tuple_v1.grantee_subject);
    assert_eq!(approver_domain["granteeKind"], tuple_v1.grantee_kind);
    assert!(
        approver_domain["fingerprint"].as_str() == Some(review_fp_v1.as_str()),
        "coordinator-approver must read separate canonical review fingerprint"
    );

    // Prepare the exact valid rev-1 typed invocation payloads (with current
    // requestId preconditions) so denied calls reuse the identical wire bodies.
    let approve_action = approver_meta
        .select_action(COPY_APPROVAL_ACTION_ID, BREG_APPROVER_PROFILE)
        .expect("coordinator-approver holds invoke on record-copy-approval");
    let revise_action = setup_meta
        .select_action(COPY_REVISE_ACTION_ID, BREG_SETUP_PROFILE)
        .expect("setup-writer holds revise-copy-request action");
    let mut target_map = Map::new();
    target_map.insert("requestId".to_owned(), json!(record_id));
    let revise_inputs = json!({
        "requestId": record_id,
        "versionId": tuple_v2.version_id,
        "contentDigest": tuple_v2.content_digest,
        "fingerprint": review_fp_v2,
    })
    .as_object()
    .expect("revise inputs object")
    .clone();

    let conditions_v1 = approver_client
        .action_target_conditions(
            &approve_action,
            &BRegActionTargetConditionsRequest::new(&approve_action, target_map.clone())
                .expect("build approval target-conditions request"),
        )
        .await
        .expect("fetch rev-1 target conditions")
        .value;
    let invoke_v1 =
        BRegActionInvocationRequest::new(&approve_action, target_map.clone(), Some(&conditions_v1))
            .expect("build rev-1 approval invocation");
    let approve_v1_wire = prepared_action_wire_body(
        &approver_client,
        &approve_action,
        &invoke_v1,
        &record_id,
        &["requestId"],
        "boundary-prepare-approve-v1",
    );

    let revise_conditions_v1 = setup_client
        .action_target_conditions(
            &revise_action,
            &BRegActionTargetConditionsRequest::new(&revise_action, target_map.clone())
                .expect("build rev-1 revise target-conditions request"),
        )
        .await
        .expect("fetch rev-1 target conditions for revise")
        .value;
    let revise_invoke_v1 = BRegActionInvocationRequest::new(
        &revise_action,
        revise_inputs.clone(),
        Some(&revise_conditions_v1),
    )
    .expect("build rev-1 revise invocation");
    let revise_v1_wire = prepared_action_wire_body(
        &setup_client,
        &revise_action,
        &revise_invoke_v1,
        &record_id,
        &["requestId", "versionId", "contentDigest", "fingerprint"],
        "boundary-prepare-revise-v1",
    );

    // Denied rev-1 calls with valid typed payloads and each caller's own ETag.
    assert_action_not_authorized(
        &breg.base_url,
        COPY_APPROVAL_ACTION_ID,
        BREG_SETUP_PROFILE,
        &setup_token,
        &approve_v1_wire,
        "boundary-setup-ungranted-approve",
    )
    .await;
    assert_conformant_patch_not_authorized(
        &breg.base_url,
        BREG_APPROVER_PROFILE,
        &approver_token,
        &record_id,
        approver_etag_v1.as_str(),
        "boundary-approver-direct-patch",
    )
    .await;
    assert_action_not_authorized(
        &breg.base_url,
        COPY_REVISE_ACTION_ID,
        BREG_APPROVER_PROFILE,
        &approver_token,
        &revise_v1_wire,
        "boundary-approver-ungranted-revise",
    )
    .await;
    let after_rev1_refusals = breg.get_copy_request(&issuer, &record_id).await;
    assert_eq!(after_rev1_refusals.revision_number(), 1);
    assert_eq!(after_rev1_refusals.disposition, INITIAL_DISPOSITION);

    // Now invoke the exact same rev-1 approval request as coordinator-approver.
    let approved_reply = approver_client
        .invoke_action(
            &approve_action,
            &invoke_v1,
            &BRegIdempotencyKey::parse("boundary-approve-v1").expect("valid key"),
        )
        .await
        .expect("coordinator-approver records approval via fixed action");
    let approved_result = approved_reply
        .value
        .results()
        .get(COPY_REQUEST_RECORD_TYPE)
        .expect("approval receipt must carry copy-request result");
    assert_eq!(approved_result.revision(), 2);
    assert_eq!(
        approved_result.record_type_identifier(),
        COPY_REQUEST_RECORD_TYPE
    );
    assert_eq!(approved_result.record_identifier(), record_uuid);

    // Repeating approval on an already-approved record must be refused by commitGuard.
    let conditions_v2 = approver_client
        .action_target_conditions(
            &approve_action,
            &BRegActionTargetConditionsRequest::new(&approve_action, target_map.clone())
                .expect("build rev-2 target-conditions request"),
        )
        .await
        .expect("fetch rev-2 target conditions")
        .value;
    let repeat_invoke =
        BRegActionInvocationRequest::new(&approve_action, target_map.clone(), Some(&conditions_v2))
            .expect("build repeat approval invocation");
    let repeat_err = expect_breg_problem(
        "repeat approval on already-approved record",
        approver_client
            .invoke_action(
                &approve_action,
                &repeat_invoke,
                &BRegIdempotencyKey::parse("boundary-approve-repeat").expect("valid key"),
            )
            .await,
        412,
        BRegProblemCode::ActionGuardFailed,
    );
    assert_eq!(
        repeat_err.guard_reason(),
        Some(APPROVAL_NOT_SUBMITTED_GUARD_REASON),
        "repeat approval guard must report exact not-submitted guard reason"
    );
    let after_repeat = breg.get_copy_request(&issuer, &record_id).await;
    assert_eq!(after_repeat.revision_number(), 2);
    assert_eq!(after_repeat.disposition, APPROVED_DISPOSITION);

    // Setup writer cannot directly read or patch an approved row once disposition != submitted.
    let _ = expect_breg_problem(
        "setup-writer read on approved record",
        setup_client
            .get_record(
                COPY_REQUEST_COLLECTION,
                &record_id,
                &BRegRecordOptions::default()
                    .access_profile(BREG_SETUP_PROFILE)
                    .expect("set setup-writer profile"),
            )
            .await,
        404,
        BRegProblemCode::ResourceNotFound,
    );

    // 3. Custodian reader: separately authorized principal, fixed read-only
    //    projection with zero direct writes or action permissions, strictly
    //    excluding internalNote / display fields.
    let (custody_client, custody_token) = breg.client_for(
        &issuer,
        BREG_CUSTODY_CLIENT,
        BREG_CUSTODY_SUBJECT,
        BREG_CUSTODY_SCOPE,
    );
    let custody_meta = custody_client
        .registry_contract(Some(BREG_CUSTODY_PROFILE))
        .await
        .expect("copy-reader must resolve its dedicated BReg access profile")
        .value;
    assert_eq!(
        custody_meta
            .select_direct_write(
                &format!("records.{COPY_REQUEST_RECORD_TYPE}.create"),
                BREG_CUSTODY_PROFILE,
            )
            .expect_err("copy-reader must have no create permission")
            .kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );
    assert_eq!(
        custody_meta
            .select_direct_write(
                &format!("records.{COPY_REQUEST_RECORD_TYPE}.patch"),
                BREG_CUSTODY_PROFILE,
            )
            .expect_err("copy-reader must have no patch permission")
            .kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );
    assert_eq!(
        custody_meta
            .select_action(COPY_APPROVAL_ACTION_ID, BREG_CUSTODY_PROFILE)
            .expect_err("copy-reader must have no approval action permission")
            .kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );
    assert_eq!(
        custody_meta
            .select_action(COPY_REVISE_ACTION_ID, BREG_CUSTODY_PROFILE)
            .expect_err("copy-reader must have no revise action permission")
            .kind(),
        BRegMetadataSelectionErrorKind::NotFound
    );

    let custody_read = custody_client
        .get_record(
            COPY_REQUEST_COLLECTION,
            &record_id,
            &BRegRecordOptions::default()
                .access_profile(BREG_CUSTODY_PROFILE)
                .expect("set copy-reader profile"),
        )
        .await
        .expect("copy-reader reads approved custody projection");
    let etag_v2 = custody_read
        .metadata
        .etag()
        .expect("approved copy-reader record carries ETag");
    assert_eq!(custody_read.value.data.revision_id, "2");
    assert_no_canary(
        "copy-reader projection",
        &json!(custody_read.value.data.domain_data),
    );
    let projected_keys: BTreeSet<&str> = custody_read
        .value
        .data
        .domain_data
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        projected_keys,
        BTreeSet::from([
            "documentId",
            "versionId",
            "contentDigest",
            "granteeSubject",
            "granteeKind",
            "disposition",
        ]),
        "copy-reader projection must expose only the exact 6 custody fields"
    );
    assert_eq!(
        custody_read.value.data.domain_data["disposition"],
        APPROVED_DISPOSITION
    );
    assert_eq!(
        custody_read.value.data.domain_data["documentId"],
        tuple_v1.document_id
    );
    assert_eq!(
        custody_read.value.data.domain_data["versionId"],
        tuple_v1.version_id
    );
    assert!(
        custody_read.value.data.domain_data["contentDigest"].as_str()
            == Some(content_digest_v1.as_str()),
        "copy-reader must read exact approved contentDigest"
    );
    assert_eq!(
        custody_read.value.data.domain_data["granteeSubject"],
        tuple_v1.grantee_subject
    );
    assert_eq!(
        custody_read.value.data.domain_data["granteeKind"],
        tuple_v1.grantee_kind
    );

    // Prepare the exact valid rev-2 typed invocation payloads (with current
    // requestId preconditions) for copy-reader's denied calls and the
    // subsequent authorized setup-writer correction.
    let approve_v2_wire = prepared_action_wire_body(
        &approver_client,
        &approve_action,
        &repeat_invoke,
        &record_id,
        &["requestId"],
        "boundary-prepare-approve-v2",
    );
    let revise_conditions_v2 = setup_client
        .action_target_conditions(
            &revise_action,
            &BRegActionTargetConditionsRequest::new(&revise_action, target_map)
                .expect("build rev-2 revise target-conditions request"),
        )
        .await
        .expect("fetch rev-2 conditions for correction")
        .value;
    let revise_invoke_v2 = BRegActionInvocationRequest::new(
        &revise_action,
        revise_inputs,
        Some(&revise_conditions_v2),
    )
    .expect("build rev-2 revise invocation");
    let revise_v2_wire = prepared_action_wire_body(
        &setup_client,
        &revise_action,
        &revise_invoke_v2,
        &record_id,
        &["requestId", "versionId", "contentDigest", "fingerprint"],
        "boundary-prepare-revise-v2",
    );

    assert_conformant_patch_not_authorized(
        &breg.base_url,
        BREG_CUSTODY_PROFILE,
        &custody_token,
        &record_id,
        etag_v2.as_str(),
        "boundary-custody-direct-patch",
    )
    .await;
    assert_action_not_authorized(
        &breg.base_url,
        COPY_APPROVAL_ACTION_ID,
        BREG_CUSTODY_PROFILE,
        &custody_token,
        &approve_v2_wire,
        "boundary-custody-ungranted-approve",
    )
    .await;
    assert_action_not_authorized(
        &breg.base_url,
        COPY_REVISE_ACTION_ID,
        BREG_CUSTODY_PROFILE,
        &custody_token,
        &revise_v2_wire,
        "boundary-custody-ungranted-revise",
    )
    .await;
    let after_custody_refusals = breg.get_copy_request(&issuer, &record_id).await;
    assert_eq!(after_custody_refusals.revision_number(), 2);
    assert_eq!(after_custody_refusals.disposition, APPROVED_DISPOSITION);

    // Copy-reader is scoped to the producer owner via a fixed row boundary:
    // a copy-request owned by a different producer must be concealed (404).
    const OTHER_PRODUCER_SUBJECT: &str = "other-office-producer";
    let (foreign_setup_client, _) = breg.client_for(
        &issuer,
        BREG_SEED_CLIENT,
        OTHER_PRODUCER_SUBJECT,
        BREG_SETUP_SCOPE,
    );
    let foreign_setup_meta = foreign_setup_client
        .registry_contract(Some(BREG_SETUP_PROFILE))
        .await
        .expect("foreign setup-writer resolves setup-writer profile")
        .value;
    let BRegDirectWrite::Create(foreign_create) = foreign_setup_meta
        .select_direct_write(
            &format!("records.{COPY_REQUEST_RECORD_TYPE}.create"),
            BREG_SETUP_PROFILE,
        )
        .expect("foreign setup-writer create binding")
    else {
        panic!("expected Create binding for foreign setup-writer");
    };
    let mut foreign_row = make_row(INITIAL_DISPOSITION);
    foreign_row.insert("owner".to_owned(), json!(OTHER_PRODUCER_SUBJECT));
    let foreign_created = foreign_setup_client
        .create_record(
            &foreign_create,
            &BRegCreateRequest::new(foreign_row).expect("build foreign copy-request"),
            &BRegIdempotencyKey::parse("boundary-seed-foreign-owner").expect("valid key"),
            BRegRecordFormat::Json,
        )
        .await
        .expect("foreign producer seeds its own submitted copy-request");
    let _ = expect_breg_problem(
        "copy-reader foreign-owner read",
        custody_client
            .get_record(
                COPY_REQUEST_COLLECTION,
                &foreign_created.value.data.record_id,
                &BRegRecordOptions::default()
                    .access_profile(BREG_CUSTODY_PROFILE)
                    .expect("set copy-reader profile"),
            )
            .await,
        404,
        BRegProblemCode::ResourceNotFound,
    );

    // Verify public profile-scoped OpenAPI for copy-reader (and export if requested).
    let openapi_response = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .expect("loopback HTTP client for OpenAPI")
        .get(format!(
            "{}/openapi.json?accessProfile={BREG_CUSTODY_PROFILE}",
            breg.base_url
        ))
        .bearer_auth(&custody_token)
        .send()
        .await
        .expect("fetch copy-reader OpenAPI");
    assert_eq!(openapi_response.status(), reqwest::StatusCode::OK);
    let openapi_bytes = openapi_response
        .bytes()
        .await
        .expect("read copy-reader OpenAPI bytes");
    verify_and_optionally_export_copy_reader_openapi(&openapi_bytes, &record_id);

    // 4. Corrected proposal advances rev 2 -> rev 3 and clears disposition back
    //    to submitted, invalidating any post-disposition grant request pinned to
    //    rev 2. Reuses the exact same rev-2 revise invocation refused to
    //    copy-reader above. Separately, replaying the stale rev-1 approval
    //    condition is refused (412 precondition.failed) without modifying rev 3;
    //    no fresh Casework review is executed here.
    let revise_reply = setup_client
        .invoke_action(
            &revise_action,
            &revise_invoke_v2,
            &BRegIdempotencyKey::parse("boundary-revise-v3").expect("valid key"),
        )
        .await
        .expect("setup-writer records corrected proposal resetting disposition");
    let revise_result = revise_reply
        .value
        .results()
        .get(COPY_REQUEST_RECORD_TYPE)
        .expect("revise receipt must carry copy-request result");
    assert_eq!(revise_result.revision(), 3);

    let after_correction = custody_client
        .get_record(
            COPY_REQUEST_COLLECTION,
            &record_id,
            &BRegRecordOptions::default()
                .access_profile(BREG_CUSTODY_PROFILE)
                .expect("set copy-reader profile"),
        )
        .await
        .expect("copy-reader observes corrected proposal");
    assert_eq!(
        after_correction.value.data.revision_id, "3",
        "correction must advance revision so any rev-2 grant request mismatches"
    );
    assert_eq!(
        after_correction.value.data.domain_data["disposition"], INITIAL_DISPOSITION,
        "correction must clear approved disposition until a fresh decision runs"
    );
    assert_eq!(
        after_correction.value.data.domain_data["versionId"],
        tuple_v2.version_id
    );
    assert!(
        after_correction.value.data.domain_data["contentDigest"].as_str()
            == Some(content_digest_v2.as_str()),
        "copy-reader must observe corrected copy contentDigest"
    );

    // Stale rev-1 approval conditions must be refused with 412 PreconditionFailed
    // and leave the corrected rev-3 submitted record unchanged.
    let _ = expect_breg_problem(
        "stale rev-1 approval after rev-3 correction",
        approver_client
            .invoke_action(
                &approve_action,
                &invoke_v1,
                &BRegIdempotencyKey::parse("boundary-stale-approve").expect("valid key"),
            )
            .await,
        412,
        BRegProblemCode::PreconditionFailed,
    );
    let after_stale_attempt = breg.get_copy_request(&issuer, &record_id).await;
    assert_eq!(after_stale_attempt.revision_number(), 3);
    assert_eq!(after_stale_attempt.disposition, INITIAL_DISPOSITION);
    assert_eq!(after_stale_attempt.version_id, VERSION_ID_V2);
    assert!(
        after_stale_attempt.fingerprint == review_fp_v2,
        "failed stale approval must preserve rev-3 review fingerprint"
    );

    println!(
        "BREG_PROFILE_BOUNDARIES_VERIFIED revAfterApprove=2 revAfterCorrection=3 custodyFields={} staleRefusal=412",
        projected_keys.len()
    );

    drop(breg);
    issuer.stop().await;
}
