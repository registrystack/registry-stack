// SPDX-License-Identifier: Apache-2.0
use chrono::{TimeDelta, TimeZone, Utc};
use registry_review_protocol::*;
use serde_json::json;
use uuid::Uuid;

fn timed() -> TimedReviewCreateRequest {
    serde_json::from_value(json!({
        "request": {
            "policy": {"id":"permit","version":"1","digest":ContentDigest::for_bytes(b"permit")},
            "subject":{"source":"registry","type":"application","id":"one","version":"3",
                       "digest":ContentDigest::for_bytes(b"application")},
            "requesterReference":"request-1",
            "initiator":{"issuer":"https://issuer.test","principalClaim":"sub","subject":"clerk"},
            "context":{"mode":"submitted","snapshot":{"band":"lower"}}
        },
        "expiresAfterSeconds":2592000
    }))
    .unwrap()
}

#[test]
fn the_guard_binds_the_original_review_and_never_uses_a_producer_instant() {
    let request = timed();
    let digest = |body: &TimedReviewCreateRequest| {
        timed_submission_digest("worker", "registry", body).unwrap()
    };
    let original = digest(&request);
    assert_ne!(
        original,
        submission_digest("worker", "registry", &request.request).unwrap()
    );
    let mut changed = request.clone();
    changed.expires_after_seconds -= 1;
    assert_ne!(original, digest(&changed));
    changed.expires_after_seconds = 0;
    assert!(changed.check().is_err());
    let body = serde_json::to_value(&request).unwrap();
    for invalid in [
        json!(-1),
        json!(1.25),
        json!("2"),
        json!(null),
        json!(4294967296u64),
    ] {
        let mut wrong = body.clone();
        wrong["expiresAfterSeconds"] = invalid;
        assert!(serde_json::from_value::<TimedReviewCreateRequest>(wrong).is_err());
    }
    for field in ["dueAt", "createdAt", "now"] {
        let mut wrong = body.clone();
        wrong[field] = json!("2027-01-01T00:00:00Z");
        assert!(serde_json::from_value::<TimedReviewCreateRequest>(wrong).is_err());
    }
    for path in [
        "/request/subject/version",
        "/request/initiator/subject",
        "/request/context/snapshot/band",
    ] {
        let mut wrong = body.clone();
        *wrong.pointer_mut(path).unwrap() = json!("different");
        assert_ne!(original, digest(&serde_json::from_value(wrong).unwrap()));
    }
}

#[test]
fn expiry_is_payload_free_and_equality_belongs_to_the_owner() {
    let request = timed();
    let created = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
    let due = created + TimeDelta::days(30);
    let admitted = TimedReviewRequestAccepted {
        accepted: ReviewRequestAccepted {
            request_id: Uuid::new_v4(),
            subject: request.request.subject.clone(),
            policy: serde_json::from_value(serde_json::to_value(&request.request.policy).unwrap())
                .unwrap(),
            submission_digest: timed_submission_digest("worker", "registry", &request).unwrap(),
        },
        created_at: created,
        due_at: due,
    };
    assert!(admitted.check_duration(2592000).is_ok());
    assert!(admitted.check_duration(2591999).is_err());
    let mut result = TimedReviewResult {
        result_id: Uuid::new_v4(),
        request_id: admitted.accepted.request_id,
        subject: admitted.accepted.subject.clone(),
        policy: admitted.accepted.policy.clone(),
        submission_digest: admitted.accepted.submission_digest.clone(),
        status: TimedReviewResultStatus::Expired,
        outcome: None,
        public_reason: None,
        result: None,
        completed_at: due,
        available_until: due + TimeDelta::days(7),
    };
    assert!(result.check_for(&admitted).is_ok());
    assert_eq!(serde_json::to_value(&result).unwrap()["status"], "expired");
    result.outcome = Some("approved".into());
    assert!(result.check_for(&admitted).is_err());
    for status in [
        ReviewResultStatus::Approved,
        ReviewResultStatus::Answered,
        ReviewResultStatus::Rejected,
    ] {
        result.status = status.into();
        result.completed_at = due;
        assert!(result.check_for(&admitted).is_err());
        result.completed_at = due - TimeDelta::microseconds(1);
        assert!(result.check_for(&admitted).is_ok());
        result.completed_at = due + TimeDelta::microseconds(1);
        assert!(result.check_for(&admitted).is_err());
    }
    result.outcome = None;
    result.status = TimedReviewResultStatus::Expired;
    result.completed_at = due - TimeDelta::microseconds(1);
    assert!(result.check_for(&admitted).is_err());
    result.completed_at = due;
    result.subject.version = "4".into();
    assert!(result.check_for(&admitted).is_err());
}

#[test]
fn closing_the_original_key_correlates_without_a_copy_of_the_snapshot() {
    let submission = timed();
    let digest = timed_submission_digest("office", "registry", &submission).unwrap();
    let key = review_submission_key_digest("office", "original");
    assert_eq!(
        key.as_str(),
        "sha256:21eb56003fcaa7ab8cd4f08ce80c48b06d1be175578d86d1044b0daa12b8a116"
    );
    assert_ne!(key, review_submission_key_digest("other", "original"));
    assert_ne!(key, review_submission_key_digest("office", "changed"));
    let request = ReviewCloseRequest {
        producer: "office".into(),
        source: "registry".into(),
        policy: submission.request.policy.clone(),
    };
    request.check().unwrap();
    let mut wire = json!(request);
    assert_eq!(wire.as_object().unwrap().len(), 3);
    wire["request"] = json!(submission.request);
    assert!(serde_json::from_value::<ReviewCloseRequest>(wire).is_err());
    let receipt = ReviewSubmissionClosure::Prevented {
        key_digest: key.clone(),
        submission_digest: digest.clone(),
    };
    let check = |id: &ContentDigest, expected: &SubmissionDigest| {
        receipt.check_for(
            id,
            expected,
            &submission.request,
            Some(submission.expires_after_seconds),
            None,
        )
    };
    check(&key, &digest).unwrap();
    assert!(check(&digest, &digest).is_err());
    assert!(check(&key, &key).is_err());
    let mut contradictory = json!(receipt);
    contradictory["result"] = json!(null);
    assert!(serde_json::from_value::<ReviewSubmissionClosure>(contradictory).is_err());
}
