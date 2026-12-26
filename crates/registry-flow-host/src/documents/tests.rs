// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_review_protocol::{ContentDigest, PolicyBinding, ReviewResultStatus};
use uuid::Uuid;

fn request() -> Invocation {
    Invocation {
        run: Uuid::new_v4(),
        step: "review".into(),
        operation: REVIEW.into(),
        operation_key: registry_platform_config::sha256_uri(b"op"),
        destination: "casework.municipal".into(),
        audience: "urn:example:municipal".into(),
        service_role: "certificate-worker".into(),
        binding_revision: "installation-1".into(),
        call: json!({"step":"review","operation":REVIEW,"policy":"certificate",
            "values":{"subject":"certificate-9:v1","name":"Ada Example"}}),
        protected: json!({"caller":{"issuer":"https://identity.example.test","subject":"applicant"},
            "start":{"application":"certificate-9:v1","name":"Ada Example",
                     "recipient":"reader-a","contact":"contact:2"},"steps":{}}),
        deadline_seconds: None,
    }
}

fn office() -> Office {
    Office {
        policy: PolicyBinding {
            id: "certificate".into(),
            version: "1".into(),
            digest: ContentDigest::for_bytes(b"certificate-policy"),
        },
        producer_id: "flow".into(),
        profile: "certificate-worker".into(),
        source: "counter".into(),
        step: "review".into(),
    }
}

#[test]
fn checked_projection_requires_original_caller_and_no_additional_payload() {
    let original = request();
    let input = Admission::read(&original).unwrap();
    input.check_review(&original, &office()).unwrap();
    for field in ["start", "caller"] {
        let mut changed = original.clone();
        changed.protected[field] = Value::Null;
        assert!(Admission::read(&changed).is_err());
    }
    for field in ["subject", "name", "contact"] {
        let mut changed = original.clone();
        changed.call["values"][field] = json!("other");
        assert!(input.check_review(&changed, &office()).is_err());
    }
    let mut changed = original.clone();
    changed.call["policy"] = json!("other");
    assert!(input.check_review(&changed, &office()).is_err());
    changed = original.clone();
    changed.protected["start"]["phone"] = json!("redacted");
    assert!(Admission::read(&changed).is_err());
}

#[test]
fn original_caller_contact_and_effect_are_part_of_the_binding() {
    let r = request();
    let phone = Recipient::Phone("+15555550100".into());
    let stamp = |r: &Invocation, target: &Recipient| {
        Admission::read(r).unwrap().bind("city", r, target).unwrap()
    };
    let saved = stamp(&r, &phone);
    for (part, field) in [
        ("caller", "issuer"),
        ("caller", "subject"),
        ("start", "application"),
        ("start", "name"),
        ("start", "contact"),
        ("start", "recipient"),
    ] {
        let mut changed = r.clone();
        changed.protected[part][field] = json!("other");
        assert_ne!(stamp(&changed, &phone), saved);
    }
    assert_ne!(stamp(&r, &Recipient::Phone("+15555550101".into())), saved);
    let mut changed = r.clone();
    changed.run = Uuid::new_v4();
    assert_ne!(stamp(&changed, &phone), saved);
    let input = Admission::read(&r).unwrap();
    let office = office();
    let sub = office.submission(&r, &input, &r.operation_key).unwrap();
    let bytes = serde_json::to_string(&sub).unwrap();
    for private in ["reader-a", "contact:2", "applicant", "15555550100"] {
        assert!(!bytes.contains(private));
    }
    let other = office.submission(&r, &input, "other").unwrap();
    assert_ne!(office.digest(&sub).unwrap(), office.digest(&other).unwrap());
}

#[test]
fn terminal_decision_is_bound_to_the_exact_untimed_receipt() {
    let r = request();
    let office = office();
    let submission = office
        .submission(&r, &Admission::read(&r).unwrap(), &r.operation_key)
        .unwrap();
    let digest = office.digest(&submission).unwrap();
    let now = chrono::Utc::now();
    let receipt = ReviewAcceptance {
        accepted: registry_review_protocol::ReviewRequestAccepted {
            request_id: Uuid::new_v4(),
            policy: office.policy.clone(),
            submission_digest: digest.clone(),
            subject: submission.subject.clone(),
        },
        created_at: now,
        due_at: None,
        recovery_deadline: now + TimeDelta::days(1),
        available_until: None,
    };
    let mut result = ReviewResult {
        request_id: receipt.accepted.request_id,
        result_id: Uuid::new_v4(),
        policy: office.policy.clone(),
        subject: submission.subject.clone(),
        status: ReviewResultStatus::Approved,
        outcome: Some("approved".into()),
        submission_digest: digest,
        public_reason: None,
        result: None,
        completed_at: now + TimeDelta::seconds(1),
        available_until: now + TimeDelta::days(2),
    };
    office.check(&submission, &receipt).unwrap();
    let mut timed = receipt.clone();
    timed.due_at = Some(now + TimeDelta::hours(1));
    assert!(office.check(&submission, &timed).is_err());
    let approved = review::decision(&receipt, &result).unwrap();
    assert_eq!(approved.1["receipt"], json!(result.result_id));
    let mut other = result.clone();
    other.subject.version = Uuid::new_v4().to_string();
    assert!(review::decision(&receipt, &other).is_err());
    other = result.clone();
    other.request_id = Uuid::new_v4();
    assert!(review::decision(&receipt, &other).is_err());
    result.status = ReviewResultStatus::Rejected;
    result.public_reason = Some("Missing information".into());
    assert!(review::decision(&receipt, &result).is_err());
    result.outcome = Some("rejected".into());
    let refused = review::decision(&receipt, &result).unwrap();
    assert_eq!(refused.1["publicReason"], "Missing information");
    assert!(refused.1.get("receipt").is_none());
    result.public_reason = None;
    assert!(review::decision(&receipt, &result).is_err());
}
