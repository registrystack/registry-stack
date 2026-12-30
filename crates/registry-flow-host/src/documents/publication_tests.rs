// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_review_protocol::{HumanIdentity, ReviewRequestAccepted, SubjectBinding};
use std::collections::BTreeMap;

struct Counters;
#[async_trait]
impl DocumentContacts for Counters {
    async fn resolve(
        &self,
        issuer: &str,
        subject: &str,
        application: &str,
        recipient: &str,
        contact: &str,
    ) -> Result<Recipient> {
        require(
            issuer == "https://identity.example.test"
                && subject == "clerk"
                && application == "00000000-0000-4000-8000-000000000001:3"
                && matches!(
                    (recipient, contact),
                    ("reader-a", "contact:1") | ("reader-b", "contact:2")
                ),
        )?;
        Ok(Recipient::Phone("+15555550100".into()))
    }
}

async fn owner() -> PublicationOwner {
    owner_of_readers_from(None).await
}

async fn owner_of_readers_from(sign_in_issuer: Option<&str>) -> PublicationOwner {
    use registry_document_generation_client::{
        DocumentGenerationClient, DocumentGenerationClientConfig,
    };
    use registry_documents_client::{DocumentsClient, DocumentsClientConfig};
    use registry_platform_httputil::PeerPolicy;
    let peer = PeerPolicy::AcceptDevelopmentPeer;
    let url = || url::Url::parse("http://127.0.0.1:38010/").unwrap();
    let hash = registry_platform_config::sha256_uri(b"template");
    PublicationOwner::install(PublicationInstallation {
        database: Arc::new(
            Database::local("postgresql://flow@127.0.0.1:38011/permits")
                .await
                .unwrap(),
        ),
        institution: "city".into(),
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
        budget_seconds: 3600,
        readers: BTreeMap::from([
            (
                "counter".into(),
                Reader {
                    recipient: "reader-a".into(),
                    recipient_sign_in_issuer: sign_in_issuer.map(Into::into),
                    contact: "contact:1".into(),
                },
            ),
            (
                "relief".into(),
                Reader {
                    recipient: "reader-b".into(),
                    recipient_sign_in_issuer: sign_in_issuer.map(Into::into),
                    contact: "contact:2".into(),
                },
            ),
        ]),
        contacts: Arc::new(Counters),
    })
    .unwrap()
}

fn publication(approved: bool) -> (Invocation, Publication) {
    let mut r = request();
    r.step = "paper".into();
    r.service_role = "permit-worker".into();
    let now = chrono::Utc::now();
    let read = SubjectBinding {
        source: "events".into(),
        subject_type: "application".into(),
        id: "00000000-0000-4000-8000-000000000001".into(),
        version: "3".into(),
        digest: ContentDigest::for_bytes(b"original"),
    };
    let policy = PolicyBinding {
        id: "street_event".into(),
        version: "2".into(),
        digest: ContentDigest::for_bytes(b"offices"),
    };
    let submission = ContentDigest::for_bytes(b"submitted");
    let request_id = Uuid::new_v4();
    let acceptance = ReviewAcceptance {
        accepted: ReviewRequestAccepted {
            request_id,
            subject: read.clone(),
            submission_digest: submission.clone(),
            policy: policy.clone(),
        },
        created_at: now,
        due_at: None,
        recovery_deadline: now + TimeDelta::days(1),
        available_until: None,
    };
    let review = ReviewResult {
        request_id,
        result_id: Uuid::new_v4(),
        subject: read.clone(),
        policy,
        submission_digest: submission,
        status: if approved {
            ReviewResultStatus::Approved
        } else {
            ReviewResultStatus::Rejected
        },
        outcome: Some(if approved { "approved" } else { "rejected" }.into()),
        public_reason: (!approved).then(|| "Insufficient capacity".into()),
        result: None,
        completed_at: now + TimeDelta::minutes(1),
        available_until: now + TimeDelta::days(2),
    };
    let initiator = HumanIdentity {
        issuer: "https://identity.example.test".into(),
        principal_claim: "sub".into(),
        subject: "clerk".into(),
    };
    let application = registry_platform_config::sha256_uri(b"scope");
    let result = review::decision(&acceptance, &review).unwrap().1;
    let event = registry_platform_config::sha256_uri(b"event");
    r.protected = json!({
    "producer":{"source":"events","eventId":"event-3","eventType":"application_submitted",
        "schema":"event-v1","objectType":"application","reference":"opaque","revision":3,"digest":event},
    "steps":{
        "fetch":{"operation":"register.read","output":{"status":"current","application":application,"attendance":240},
            "evidence":{"subject":read,"initiator":initiator}},
        "approval":{"operation":"offices.review","output":result,"acceptance":{"binding":{"receipt":acceptance}},
            "evidence":{"round":{"receipt":acceptance},"result":review}}
    }});
    let committed = if approved {
        let permit = Uuid::new_v4().to_string();
        let issued_at = now + TimeDelta::minutes(2);
        let conditions = "Keep the east exit open";
        let values =
            json!({"permit":permit,"issuedAt":issued_at,"capacity":240,"conditions":conditions});
        let mut output = values.clone();
        output["status"] = json!("committed");
        r.protected["steps"]["registered"] = json!({"operation":"register.action","output":output,
            "evidence":{"receipt":"verified-by-host"}});
        r.operation = RENDER.into();
        r.destination = "render.certificates".into();
        r.call = json!({"step":r.step,"operation":RENDER,"template":"permit","version":"1","documentType":"permit","values":values});
        Some(CommittedPermit {
            permit,
            issued_at,
            capacity: 240,
            conditions: conditions.into(),
        })
    } else {
        r.operation = NOTICE.into();
        r.destination = "messaging.counter".into();
        r.call = json!({"step":r.step,"operation":NOTICE,"template":"refused","version":"1","sender":"counter","locale":"en","evidence":"delivered","selector":"counter",
            "values":{"application":application,"reason":"Insufficient capacity"}});
        None
    };
    (
        r,
        Publication {
            application,
            initiator,
            acceptance,
            review,
            committed,
        },
    )
}

#[tokio::test]
async fn render_requires_the_original_verified_commit_and_checked_projection() {
    let owner = owner().await;
    let (mut r, p) = publication(true);
    assert!(owner.permits(&r, p.clone()).await);
    let prepared = owner.prepare(&r, p.clone()).await.unwrap().unwrap();
    for value in [
        "reader-a",
        "reader-b",
        "clerk",
        "15555550100",
        "Keep the east exit open",
    ] {
        assert!(!prepared.to_string().contains(value));
    }
    for key in ["permit", "capacity", "conditions", "issuedAt"] {
        let mut changed = r.clone();
        changed.call["values"][key] = Value::Null;
        assert!(!owner.permits(&changed, p.clone()).await);
        changed = r.clone();
        changed.protected["steps"]["registered"]["output"][key] = Value::Null;
        assert!(!owner.permits(&changed, p.clone()).await);
    }
    let mut changed = r.clone();
    changed.protected["producer"]["revision"] = json!(4);
    assert!(!owner.permits(&changed, p.clone()).await);
    let mut mismatch = p.clone();
    mismatch.review.request_id = Uuid::new_v4();
    assert!(!owner.permits(&r, mismatch).await);
    let mut no_permit = p.clone();
    no_permit.committed = None;
    assert!(!owner.permits(&r, no_permit).await);
    r.call["version"] = json!("2");
    assert!(!owner.permits(&r, p.clone()).await);
    r.call["documentType"] = json!("permit-summary");
    assert!(owner.permits(&r, p.clone()).await);
    r.protected["prepared"] = prepared;
    assert!(matches!(
        owner.observe(&r, Mode::Dispatch, None, p).await,
        Observation::Invalid
    ));
}

#[tokio::test]
async fn public_refusal_is_bound_to_the_selected_counter_without_matching_by_phone() {
    let owner = owner().await;
    let (mut r, p) = publication(false);
    let saved = owner.prepare(&r, p.clone()).await.unwrap().unwrap();
    let mut changed = r.clone();
    changed.call["values"]["reason"] = json!("private comment");
    assert!(!owner.permits(&changed, p.clone()).await);
    changed = r.clone();
    changed.call["values"]["document"] = json!("other");
    assert!(!owner.permits(&changed, p.clone()).await);
    r.call["selector"] = json!("relief");
    assert!(owner.permits(&r, p.clone()).await);
    r.protected["prepared"] = saved;
    assert!(!owner.permits(&r, p).await);
}

#[tokio::test]
async fn an_operator_can_add_where_a_reader_signs_in_while_the_run_waits() {
    let (mut r, p) = publication(false);
    let saved = owner().await.prepare(&r, p.clone()).await.unwrap().unwrap();
    r.protected["prepared"] = saved;
    let named = owner_of_readers_from(Some("https://people.example.test")).await;
    assert!(named.permits(&r, p).await);
}
