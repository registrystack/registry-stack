// SPDX-License-Identifier: Apache-2.0

use super::*;
use registry_review_protocol::{ContentDigest, PolicyBinding, ReviewResultStatus};
use uuid::Uuid;

#[path = "publication_tests.rs"]
mod publication;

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
    for raw in [
        "tel:12345",
        "sms:12345",
        "mailto:example",
        "https://example.test",
    ] {
        changed.protected["start"]["contact"] = json!(raw);
        assert!(Admission::read(&changed).is_err());
    }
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
    let mut elsewhere = r.clone();
    elsewhere.protected["start"]["recipientSignInIssuer"] = json!("https://people.example.test");
    assert_ne!(stamp(&elsewhere, &phone), saved);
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

fn certificate_acceptance(
    office: &Office,
    submission: &registry_review_protocol::ReviewCreateRequest,
) -> ReviewAcceptance {
    let now = chrono::Utc::now();
    ReviewAcceptance {
        accepted: registry_review_protocol::ReviewRequestAccepted {
            request_id: Uuid::new_v4(),
            policy: office.policy.clone(),
            submission_digest: office.digest(submission).unwrap(),
            subject: submission.subject.clone(),
        },
        created_at: now,
        due_at: None,
        recovery_deadline: now + TimeDelta::days(1),
        available_until: None,
    }
}

#[tokio::test]
async fn lost_certificate_creation_reads_the_original_untimed_acceptance() {
    use registry_platform_httputil::PeerPolicy;
    use std::io::{BufRead, BufReader, Write};

    let r = request();
    let office = office();
    let submission = office
        .submission(&r, &Admission::read(&r).unwrap(), &r.operation_key)
        .unwrap();
    let receipt = certificate_acceptance(&office, &submission);
    let response = serde_json::to_string(&receipt).unwrap();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = format!("http://{}/", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        let mut lines = BufReader::new(&peer).lines().map(|line| line.unwrap());
        assert_eq!(
            lines.next().unwrap(),
            "GET /v1/review-submissions/acceptance?accessProfile=certificate-worker HTTP/1.1"
        );
        let mut key = None;
        let mut digest = None;
        for line in lines.take_while(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').unwrap();
            match name.to_ascii_lowercase().as_str() {
                "idempotency-key" => key = Some(value.trim().to_owned()),
                "registry-review-submission-digest" => digest = Some(value.trim().to_owned()),
                "content-length" => assert_eq!(value.trim(), "0"),
                "transfer-encoding" => panic!("lookup must not carry a body"),
                _ => {}
            }
        }
        write!(
            peer,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
            Traceparent: 00-0123456789abcdef0123456789abcdef-0123456789abcdef-01\r\n\
            Registry-Review-Producer: flow\r\nContent-Length: {}\r\n\r\n{response}",
            response.len()
        )
        .unwrap();
        (key, digest)
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new(
        endpoint.parse().unwrap(),
        PeerPolicy::AcceptDevelopmentPeer,
    ))
    .unwrap();
    let token = BearerToken::new("fixture").unwrap();
    let original = office
        .lookup(&client, &token, &r.operation_key, &submission)
        .await
        .unwrap()
        .unwrap();
    let (key, digest) = server.join().unwrap();
    assert_eq!(key, Some(r.operation_key));
    assert_eq!(
        digest.as_deref(),
        Some(receipt.accepted.submission_digest.as_str())
    );
    assert!(receipt == original);
}

#[test]
fn terminal_decision_is_bound_to_the_exact_untimed_receipt() {
    let r = request();
    let office = office();
    let submission = office
        .submission(&r, &Admission::read(&r).unwrap(), &r.operation_key)
        .unwrap();
    let receipt = certificate_acceptance(&office, &submission);
    let now = receipt.created_at;
    let digest = receipt.accepted.submission_digest.clone();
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

struct NoAuthority;
#[async_trait]
impl TokenProvider for NoAuthority {
    async fn bearer_token(
        &self,
    ) -> std::result::Result<BearerToken, registry_platform_httputil::client::TokenError> {
        panic!("invalid or unprepared work must not ask for a product credential")
    }
}

struct Directory(std::sync::atomic::AtomicBool);

#[async_trait]
impl DocumentContacts for Directory {
    async fn resolve(
        &self,
        issuer: &str,
        subject: &str,
        application: &str,
        recipient: &str,
        contact: &str,
    ) -> Result<Recipient> {
        if (issuer, subject, application, recipient, contact)
            != (
                "https://identity.example.test",
                "applicant",
                "certificate-9:v1",
                "reader-a",
                "contact:2",
            )
        {
            return Err(Error::Denied);
        }
        let changed = self.0.load(std::sync::atomic::Ordering::SeqCst);
        Ok(Recipient::Phone(
            if changed {
                "+15555550101"
            } else {
                "+15555550100"
            }
            .into(),
        ))
    }
}

async fn installation(contacts: Arc<Directory>) -> DocumentOwner {
    use registry_document_generation_client::{
        DocumentGenerationClient, DocumentGenerationClientConfig,
    };
    use registry_documents_client::{DocumentsClient, DocumentsClientConfig};
    use registry_platform_httputil::PeerPolicy;

    let peer = PeerPolicy::AcceptDevelopmentPeer;
    let url = || url::Url::parse("http://127.0.0.1:38010/").unwrap();
    let o = office();
    let hash = registry_platform_config::sha256_uri(b"fixture");
    let config = DocumentInstallation {
        database: Arc::new(
            Database::local("postgresql://flow@127.0.0.1:38011/certificates")
                .await
                .unwrap(),
        ),
        institution: "city".into(),
        office_url: url(),
        office_peer: peer,
        office_token: Arc::new(NoAuthority),
        office_policy: o.policy,
        producer_id: o.producer_id,
        producer_profile: o.profile,
        source: o.source,
        document_generation: DocumentGenerationClient::new(
            DocumentGenerationClientConfig::new(url().to_string()),
            peer,
        )
        .unwrap(),
        documents: DocumentsClient::new(DocumentsClientConfig::new(url(), peer)).unwrap(),
        notifications: registry_notifications_client::NotificationsClientConfig::new(url(), peer),
        document_generation_token: Arc::new(NoAuthority),
        store_token: Arc::new(NoAuthority),
        grant_token: Arc::new(NoAuthority),
        message_token: Arc::new(NoAuthority),
        policy: serde_json::from_value(
            json!({"id":"issued_certificates","version":"1","digest":hash}),
        )
        .unwrap(),
        render_package_digest: hash,
        custodian: "office".into(),
        contacts,
        review_step: o.step,
        budget_seconds: 3600,
    };
    DocumentOwner::install(config).unwrap()
}

#[tokio::test]
async fn certificate_owner_installs_payload_cleanup_after_the_journal() {
    let owner = installation(Arc::new(Directory(false.into()))).await;
    let ids: Vec<_> = owner
        .migrations()
        .iter()
        .map(|migration| migration.id)
        .collect();
    assert_eq!(
        ids,
        [
            "handoff-v1",
            "handoff-retention-v1",
            "handoff-upload-v1",
            "handoff-terminal-v1",
            "handoff-spent-v1"
        ]
    );
}

#[tokio::test]
async fn replay_rejects_changed_contact_and_operation_before_credential_use() {
    let directory = Arc::new(Directory(false.into()));
    let owner = installation(directory.clone()).await;
    let mut r = request();
    assert!(matches!(
        owner.observe(&r, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
    assert!(owner.permits(&r).await);
    let saved = owner.prepare(&r).await.unwrap().unwrap();
    for secret in [
        "applicant",
        "reader-a",
        "contact:2",
        "15555550100",
        "Ada Example",
    ] {
        assert!(!saved.to_string().contains(secret));
    }
    r.protected["prepared"] = saved;
    assert!(owner.permits(&r).await);
    assert!(matches!(
        owner.observe(&r, Mode::ResumeUpload, None).await,
        Observation::Invalid
    ));
    let mut changed = r.clone();
    changed.operation_key = registry_platform_config::sha256_uri(b"new");
    assert!(matches!(
        owner.observe(&changed, Mode::Lookup, None).await,
        Observation::Invalid
    ));
    changed = r.clone();
    changed.protected["start"]["recipient"] = json!("reader-b");
    assert!(matches!(
        owner.observe(&changed, Mode::Lookup, None).await,
        Observation::Denied
    ));
    directory.0.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(!owner.permits(&r).await);
    assert!(matches!(
        owner.observe(&r, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
}

#[tokio::test]
async fn refusal_is_the_only_allowed_message_and_cannot_enable_rendering() {
    let owner = installation(Arc::new(Directory(false.into()))).await;
    let mut r = request();
    let trace = owner.prepare(&r).await.unwrap().unwrap();
    let sub = owner
        .office
        .submission(&r, &Admission::read(&r).unwrap(), &r.operation_key)
        .unwrap();
    let receipt = certificate_acceptance(&owner.office, &sub);
    let now = receipt.created_at;
    let request_id = receipt.accepted.request_id;
    let accepted = Acceptance {
        binding: json!({"trace":trace,"receipt":receipt}),
        created_at: now,
        due_at: None,
        available_until: receipt.recovery_deadline,
    };
    let result = ReviewResult {
        request_id,
        result_id: Uuid::new_v4(),
        subject: receipt.accepted.subject.clone(),
        policy: receipt.accepted.policy.clone(),
        submission_digest: receipt.accepted.submission_digest.clone(),
        status: ReviewResultStatus::Rejected,
        outcome: Some("rejected".into()),
        public_reason: Some("Incorrect name".into()),
        result: None,
        completed_at: now + TimeDelta::minutes(1),
        available_until: now + TimeDelta::days(1),
    };
    let (_, output) = review::decision(&receipt, &result).unwrap();
    r.protected["steps"]["review"] = json!({"operation":REVIEW,"operationKey":r.operation_key,
        "evidence":{"trace":trace,"receipt":result},"acceptance":accepted,"output":output});
    r.step = "reason".into();
    r.operation = NOTICE.into();
    r.destination = "messaging.counter".into();
    r.operation_key = registry_platform_config::sha256_uri(b"notice");
    r.call = json!({"step":"reason","operation":NOTICE,"sender":"counter","template":"refused",
        "version":"1","locale":"en","evidence":"delivered",
        "values":{"contact":"contact:2","reason":"Incorrect name"}});
    let saved = owner.prepare(&r).await.unwrap().unwrap();
    assert!(!saved.to_string().contains("Incorrect name"));
    let mut changed = r.clone();
    changed.protected["steps"]["review"]["operationKey"] =
        json!(registry_platform_config::sha256_uri(b"other"));
    assert!(owner.prepare(&changed).await.is_err());
    changed = r.clone();
    changed.call["values"]["reason"] = json!("Private reason");
    assert!(owner.prepare(&changed).await.is_err());
    changed = r.clone();
    changed.call["evidence"] = json!("accepted");
    assert!(owner.prepare(&changed).await.is_err());
    r.step = "make".into();
    r.operation = RENDER.into();
    r.destination = "render.certificates".into();
    r.operation_key = registry_platform_config::sha256_uri(b"make");
    r.call = json!({"step":"make","operation":RENDER,"template":"certificate","version":"2",
        "documentType":"certificate","values":{"name":"Ada Example","issuedAt":result.completed_at}});
    assert!(owner.prepare(&r).await.is_err());
}
