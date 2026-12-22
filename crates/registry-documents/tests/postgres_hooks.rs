// SPDX-License-Identifier: Apache-2.0

//! Database-backed tests of the Document Store's after-commit observer
//! hooks: a verification verdict or a grant change captures exactly one
//! delivery per matching hook inside its own transaction, a transition that
//! rolls back captures nothing, delivery signs and sends the stored
//! canonical envelope, a returned proposal is refused, and a destination
//! that keeps failing is retried and then dead-lettered without ever
//! reaching the transition it reports.

mod support;

use std::sync::Arc;
use std::time::SystemTime;

use registry_documents::erasure::CleanupError;
use registry_documents::runtime::{
    prepare_with_posture, prepare_with_verifier, Prepared, RuntimeError,
};
use registry_documents_core::{
    DOCUMENT_GRANT_CHANGED_EVENT_SCHEMA_ID, DOCUMENT_VERSION_READY_EVENT_SCHEMA_ID,
    DOCUMENT_VERSION_REJECTED_EVENT_SCHEMA_ID,
};
use registry_platform_crypto::delivery_signature::{
    verify, DeliveryKey, DeliveryKeys, SignedContent, DELIVERY_TOLERANCE,
};
use registry_platform_hooks::delivery::{DeliveryError, DeliveryOutcome};
use serde_json::{json, Value};
use support::{
    pdf, reservation, Api, Deployment, FakeVerifier, APP, APPROVE, CITIZEN, DATABASE_STORAGE,
    DISABLED_VERIFIER, HOOK_KEY, READER, REJECT, STARTER_PROJECT, UNREACHABLE_HOOKS_URL,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PDF: &str = "application/pdf";
const SOURCE: &str = "urn:registrystack:documents:civil-registry-documents";

fn assert_signed_delivery(request: &wiremock::Request, stored: &[u8], key_bytes: &[&[u8]]) {
    assert_eq!(request.body, stored, "the stored canonical bytes are sent");
    for name in ["authorization", "proxy-authorization", "cookie"] {
        assert!(
            !request.headers.contains_key(name),
            "signed observer delivery carried a {name} header"
        );
    }
    let envelope: Value = serde_json::from_slice(stored).unwrap();
    let header = |name: &str| {
        request.headers[name]
            .to_str()
            .unwrap_or_else(|_| panic!("invalid {name} header"))
    };
    let mut headers = request
        .headers
        .keys()
        .map(|name| name.as_str())
        .filter(|name| !matches!(*name, "host" | "content-length" | "connection"))
        .collect::<Vec<_>>();
    headers.sort_unstable();
    assert_eq!(
        headers,
        [
            "accept",
            "content-type",
            "webhook-id",
            "webhook-signature",
            "webhook-timestamp",
        ]
    );
    assert_eq!(header("accept"), "application/json");
    assert_eq!(header("content-type"), "application/json");
    assert_eq!(header("webhook-id"), envelope["id"].as_str().unwrap());

    let signature = header("webhook-signature");
    let entries = signature.split(' ').collect::<Vec<_>>();
    assert_eq!(entries.len(), key_bytes.len());
    for (entry, bytes) in entries.into_iter().zip(key_bytes) {
        assert!(entry.starts_with("v1,"), "invalid signature entry version");
        let keys = DeliveryKeys::new(DeliveryKey::new(bytes).unwrap(), None).unwrap();
        verify(
            &keys,
            SignedContent {
                id: header("webhook-id"),
                timestamp: header("webhook-timestamp"),
                signature: entry,
                body: &request.body,
            },
            SystemTime::now(),
            DELIVERY_TOLERANCE,
        )
        .expect("the signature authenticates the exact received bytes");
    }
}

/// A second observer on `document-version.ready`, so one verdict must
/// capture one delivery for each.
const READY_MIRROR: &str = "
  - id: ready-mirror
    phase: after
    trigger: document-version.ready
    policies: [citizen-delivery]
    projection: [documentId]
    handler:
      type: url
      destinationId: owning-system-events
";

fn two_ready_observers() -> String {
    let project = STARTER_PROJECT.replacen("\nhooks:\n", &format!("\nhooks:{READY_MIRROR}"), 1);
    assert_ne!(
        project, STARTER_PROJECT,
        "the starter project declares hooks"
    );
    project
}

async fn deployment(project: &str) -> Deployment {
    let deployment = Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, project).await;
    deployment.migrate().await;
    deployment
}

async fn start(deployment: &Deployment, verifier: &Arc<FakeVerifier>) -> (Prepared, Api) {
    let prepared =
        prepare_with_verifier(&deployment.runtime, verifier.clone(), support::TEST_POSTURE)
            .await
            .expect("the runtime prepares");
    let api = Api::new(&prepared);
    (prepared, api)
}

async fn upload(api: &Api, seed: u8) -> (String, String) {
    let content = pdf(512, seed);
    let reserved = api
        .reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
        .await;
    let (document, version, path) = reservation(&reserved);
    let put = api
        .put(APP, &path, PDF, axum::body::Body::from(content))
        .await;
    assert_eq!(put.status, 200, "{}", String::from_utf8_lossy(&put.body));
    (document, version)
}

/// Every captured event in capture order: its hook, its delivery count,
/// and its stored canonical envelope.
async fn captured(deployment: &Deployment) -> Vec<(String, i64, Value)> {
    let schema = &deployment.schema;
    let rows = deployment
        .admin
        .query(
            &format!(
                "SELECT o.event_type,
                        (SELECT count(*) FROM {schema}.registry_webhook_deliveries d
                          WHERE d.event_id = o.event_id),
                        o.payload
                   FROM {schema}.registry_outbox AS o ORDER BY o.created_at, o.event_type"
            ),
            &[],
        )
        .await
        .expect("read the captured events");
    rows.iter()
        .map(|row| {
            let payload: Vec<u8> = row.get(2);
            (
                row.get(0),
                row.get(1),
                serde_json::from_slice(&payload).expect("a canonical JSON envelope"),
            )
        })
        .collect()
}

#[tokio::test]
async fn both_postures_capture_the_original_envelope_bytes() {
    for declared in ["production", "development"] {
        assert_canonical_capture(declared).await;
    }
}

async fn assert_canonical_capture(declared: &str) {
    const HTTP_VERIFIER: &str = "contentVerification:\n  type: http\n  url: http://127.0.0.1:9/verify\n  authorizationRef: secret:file/verifier-token\n  policyId: documents-default\n";
    let mut deployment = Deployment::new(DATABASE_STORAGE, HTTP_VERIFIER).await;
    deployment.secret("verifier-token", "synthetic-verifier-token");
    let posture = registry_platform_config::declared_from(Some(declared), None).unwrap();
    let config =
        registry_documents::config::RuntimeConfig::load_with_posture(&deployment.runtime, posture)
            .unwrap();
    registry_documents::runtime::apply_activation(&config, &Default::default())
        .await
        .unwrap();
    let prepared = prepare_with_verifier(
        &deployment.runtime,
        FakeVerifier::new("binding-a", APPROVE),
        posture,
    )
    .await
    .unwrap();
    let (document, version) = upload(&Api::new(&prepared), 3).await;
    assert_eq!(prepared.verify_due().await, 1);
    let stored: Vec<u8> = deployment
        .scalar("SELECT payload FROM registry_outbox")
        .await;
    let envelope: Value = serde_json::from_slice(&stored).unwrap();
    let digest: String = deployment
        .scalar("SELECT verified_digest FROM documents_versions")
        .await;
    // Original (pre-posture) canonical wire form, with this run's generated
    // event identity, timestamp, revisions and digests substituted.
    let recorded = format!(
        concat!(
            r#"{{"causation":{{"hop":0,"root":{event}}},"data":{{"documentId":"{document}","policyId":"citizen-delivery","policyVersion":{policy},"versionDigest":"{digest}","versionId":"{version}"}},"#,
            r#""dataschema":"{schema}","id":{event},"source":"{source}","subject":{{"recordReference":"/v1/documents/{document}/versions/{version}","recordRevision":3}},"#,
            r#""time":{time},"type":"document-version-ready"}}"#,
        ),
        event = envelope["id"],
        policy = envelope["data"]["policyVersion"],
        schema = DOCUMENT_VERSION_READY_EVENT_SCHEMA_ID,
        source = SOURCE,
        time = envelope["time"],
        document = document,
        version = version,
        digest = digest,
    );
    assert_eq!(stored, recorded.as_bytes(), "{declared}");
}

async fn delivery_count(deployment: &Deployment) -> i64 {
    deployment
        .scalar("SELECT count(*) FROM registry_webhook_deliveries")
        .await
}

fn hook_delivery_entries(deployment: &Deployment) -> Vec<Value> {
    deployment
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["record"]["event"] == "documents.hook-delivery")
        .collect()
}

#[tokio::test]
async fn a_verdict_captures_one_delivery_per_matching_observer_with_the_closed_projection() {
    let deployment = deployment(&two_ready_observers()).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 3).await;
    assert!(
        captured(&deployment).await.is_empty(),
        "an upload alone reports nothing"
    );

    assert_eq!(prepared.verify_due().await, 1);
    let events = captured(&deployment).await;
    assert_eq!(events.len(), 2, "one event per matching observer");
    let by_hook = |hook: &str| {
        events
            .iter()
            .find(|(id, _, _)| id == hook)
            .unwrap_or_else(|| panic!("an event for {hook}"))
    };
    let (_, deliveries, ready) = by_hook("document-version-ready");
    assert_eq!(*deliveries, 1);
    assert_eq!(ready["type"], "document-version-ready");
    assert_eq!(ready["source"], SOURCE);
    assert!(ready.get("posture").is_none());
    assert_eq!(ready["dataschema"], DOCUMENT_VERSION_READY_EVENT_SCHEMA_ID);
    assert_eq!(
        ready["subject"],
        json!({
            "recordReference": format!("/v1/documents/{document}/versions/{version}"),
            // Reserved, finalized, then approved.
            "recordRevision": 3,
        })
    );
    let digest: String = deployment
        .scalar("SELECT verified_digest FROM documents_versions")
        .await;
    assert_eq!(
        ready["data"],
        json!({
            "documentId": document,
            "policyId": "citizen-delivery",
            "policyVersion": ready["data"]["policyVersion"],
            "versionDigest": digest,
            "versionId": version,
        })
    );
    assert!(ready["data"]["policyVersion"].is_string());
    let (_, deliveries, mirror) = by_hook("ready-mirror");
    assert_eq!(*deliveries, 1);
    assert_eq!(mirror["type"], "ready-mirror");
    assert_eq!(mirror["dataschema"], DOCUMENT_VERSION_READY_EVENT_SCHEMA_ID);
    assert_eq!(mirror["data"], json!({"documentId": document}));

    // The envelope never carries content, labels, media types, names, or
    // anyone's subject.
    for (_, _, envelope) in &events {
        let text = envelope.to_string();
        for forbidden in [PDF, CITIZEN.subject, APP.subject, "label", "mediaType"] {
            assert!(!text.contains(forbidden), "{forbidden} leaked into {text}");
        }
    }

    // Verifying the same version again changes nothing and reports nothing.
    deployment
        .execute(
            "UPDATE documents_verification_jobs
                SET state = 'pending', next_attempt_at = now(), delivered_at = NULL",
        )
        .await;
    prepared.verify_due().await;
    assert_eq!(delivery_count(&deployment).await, 2);
    let revision: i64 = deployment
        .scalar("SELECT revision FROM documents_versions")
        .await;
    assert_eq!(revision, 3, "a repeated approval is not a change");
}

#[tokio::test]
async fn a_version_approved_again_after_a_verifier_rebind_reports_ready_again() {
    let deployment = deployment(STARTER_PROJECT).await;
    let first = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &first).await;
    let (document, version) = upload(&api, 11).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(delivery_count(&deployment).await, 1);
    drop((prepared, api));

    // A restart under another verifier binding suspends the version and
    // reports nothing until the new binding approves it.
    let second = FakeVerifier::new("binding-b", APPROVE);
    let (restarted, api) = start(&deployment, &second).await;
    assert_eq!(
        api.read(APP, &document).await.json()["version"]["status"],
        "suspended"
    );
    assert_eq!(delivery_count(&deployment).await, 1);
    deployment
        .execute(
            "UPDATE documents_verification_jobs SET next_attempt_at = now()
              WHERE state = 'pending'",
        )
        .await;
    restarted.verify_due().await;
    let events = captured(&deployment).await;
    assert_eq!(events.len(), 2, "ready once per transition into ready");
    for (hook, deliveries, envelope) in &events {
        assert_eq!(hook, "document-version-ready");
        assert_eq!(*deliveries, 1);
        assert_eq!(envelope["data"]["versionId"], version.as_str());
    }
    assert_ne!(events[0].2["id"], events[1].2["id"]);
    // Finalize, approve, suspend on rebind, approve again: each recorded
    // change advances the version's revision, so the second report names a
    // later revision than the first and a receiver can order them.
    let revision = |envelope: &Value| envelope["subject"]["recordRevision"].as_i64().unwrap();
    let (first, second) = (revision(&events[0].2), revision(&events[1].2));
    assert!(first > 1, "the approval advanced the version's revision");
    assert_eq!(second, first + 2, "a suspension and an approval later");
    let stored: i64 = deployment
        .scalar("SELECT revision FROM documents_versions")
        .await;
    assert_eq!(stored, second);
}

#[tokio::test]
async fn a_hook_hears_nothing_about_a_document_under_a_policy_it_does_not_name() {
    // Every starter hook names every starter policy; narrow them all to one
    // policy the citizen's upload is not held under.
    let all = "policies: [citizen-delivery, institutional-custody, named-share]";
    assert_eq!(STARTER_PROJECT.matches(all).count(), 3);
    let project = STARTER_PROJECT.replace(all, "policies: [institutional-custody]");
    let deployment = deployment(&project).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 14).await;
    let policy: String = deployment
        .scalar("SELECT policy_id FROM documents_documents")
        .await;
    assert_eq!(policy, "citizen-delivery");

    assert_eq!(prepared.verify_due().await, 1);
    let issued = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    assert_eq!(
        issued.status,
        201,
        "{}",
        String::from_utf8_lossy(&issued.body)
    );
    let grant = issued.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(api.revoke(CITIZEN, &grant).await.status, 200);
    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    assert!(
        captured(&deployment).await.is_empty(),
        "no transition under an unnamed policy captures a delivery"
    );
    assert_eq!(delivery_count(&deployment).await, 0);
}

#[tokio::test]
async fn a_rejection_captures_the_rejected_event_once() {
    let deployment = deployment(STARTER_PROJECT).await;
    let verifier = FakeVerifier::new("binding-a", REJECT);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 4).await;
    assert_eq!(prepared.verify_due().await, 1);
    let events = captured(&deployment).await;
    assert_eq!(events.len(), 1);
    let (hook, deliveries, rejected) = &events[0];
    assert_eq!(hook, "document-version-rejected");
    assert_eq!(*deliveries, 1);
    assert_eq!(rejected["type"], "document-version-rejected");
    assert_eq!(
        rejected["dataschema"],
        DOCUMENT_VERSION_REJECTED_EVENT_SCHEMA_ID
    );
    assert_eq!(rejected["data"]["documentId"], document.as_str());
    assert_eq!(rejected["data"]["versionId"], version.as_str());
    assert_eq!(
        rejected["data"].as_object().unwrap().len(),
        4,
        "exactly the starter hook's projection"
    );

    deployment
        .execute(
            "UPDATE documents_verification_jobs
                SET state = 'pending', next_attempt_at = now(), delivered_at = NULL",
        )
        .await;
    prepared.verify_due().await;
    assert_eq!(
        delivery_count(&deployment).await,
        1,
        "a second rejection reports nothing"
    );
}

#[tokio::test]
async fn grant_issue_and_revoke_each_capture_one_event_and_repeats_capture_none() {
    let deployment = deployment(STARTER_PROJECT).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 5).await;
    assert_eq!(prepared.verify_due().await, 1);
    let after_ready = delivery_count(&deployment).await;
    assert_eq!(after_ready, 1);

    let key = uuid::Uuid::new_v4().to_string();
    let issued = api
        .grant_with_key(CITIZEN, &key, &document, &version, READER.subject, None)
        .await;
    assert_eq!(
        issued.status,
        201,
        "{}",
        String::from_utf8_lossy(&issued.body)
    );
    let grant = issued.json()["id"].as_str().unwrap().to_owned();
    let expires_at = issued.json()["expiresAt"].clone();
    assert!(expires_at.is_string());
    let replayed = api
        .grant_with_key(CITIZEN, &key, &document, &version, READER.subject, None)
        .await;
    assert_eq!(replayed.json()["id"], grant.as_str());
    assert_eq!(
        delivery_count(&deployment).await,
        after_ready + 1,
        "a replayed issue reports nothing"
    );

    assert_eq!(api.revoke(CITIZEN, &grant).await.status, 200);
    assert_eq!(api.revoke(CITIZEN, &grant).await.status, 200);
    assert_eq!(
        delivery_count(&deployment).await,
        after_ready + 2,
        "a repeated revocation reports nothing"
    );

    let events = captured(&deployment).await;
    let grant_events = events
        .iter()
        .filter(|(hook, _, _)| hook == "document-grant-changed")
        .map(|(_, deliveries, envelope)| {
            assert_eq!(*deliveries, 1);
            envelope
        })
        .collect::<Vec<_>>();
    assert_eq!(grant_events.len(), 2);
    for (envelope, change, revision) in [
        (grant_events[0], "issued", 1),
        (grant_events[1], "revoked", 2),
    ] {
        assert_eq!(envelope["type"], "document-grant-changed");
        assert_eq!(
            envelope["dataschema"],
            DOCUMENT_GRANT_CHANGED_EVENT_SCHEMA_ID
        );
        assert_eq!(
            envelope["subject"],
            json!({
                "recordReference": format!("/v1/document-grants/{grant}"),
                "recordRevision": revision,
            })
        );
        assert_eq!(
            envelope["data"],
            json!({
                "actorKind": "human",
                "change": change,
                "documentId": document,
                "expiresAt": expires_at,
                "grantId": grant,
                "versionId": version,
            })
        );
        let text = envelope.to_string();
        assert!(!text.contains(READER.subject), "the grantee never leaks");
        assert!(
            !text.contains(APP.subject),
            "the reserving system never leaks"
        );
        assert!(!text.contains(CITIZEN.subject), "the issuer never leaks");
    }
}

/// The revoked grant events captured so far, by grant id.
fn revoked_grant_events(events: &[(String, i64, Value)]) -> Vec<&Value> {
    events
        .iter()
        .filter(|(hook, _, envelope)| {
            hook == "document-grant-changed" && envelope["data"]["change"] == "revoked"
        })
        .map(|(_, deliveries, envelope)| {
            assert_eq!(*deliveries, 1);
            envelope
        })
        .collect()
}

#[tokio::test]
async fn a_removal_captures_one_revoked_event_per_grant_it_revokes_and_a_repeat_none() {
    let deployment = deployment(STARTER_PROJECT).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 12).await;
    assert_eq!(prepared.verify_due().await, 1);
    let mut active = Vec::new();
    let mut expiries = std::collections::BTreeMap::new();
    for grantee in ["reader-one", "reader-two", "reader-three"] {
        let issued = api.grant(CITIZEN, &document, &version, grantee, None).await;
        assert_eq!(
            issued.status,
            201,
            "{}",
            String::from_utf8_lossy(&issued.body)
        );
        let grant = issued.json()["id"].as_str().unwrap().to_owned();
        expiries.insert(grant.clone(), issued.json()["expiresAt"].clone());
        active.push(grant);
    }
    let already = api
        .grant(CITIZEN, &document, &version, "reader-revoked", None)
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(api.revoke(CITIZEN, &already).await.status, 200);
    let before = captured(&deployment).await;
    assert_eq!(revoked_grant_events(&before).len(), 1);

    let removed = api.erase(CITIZEN, &document).await;
    assert_eq!(
        removed.status,
        200,
        "{}",
        String::from_utf8_lossy(&removed.body)
    );
    let after = captured(&deployment).await;
    assert_eq!(after.len(), before.len() + active.len());
    let revoked = revoked_grant_events(&after);
    let mut reported = revoked[1..]
        .iter()
        .map(|envelope| {
            let grant = envelope["data"]["grantId"].as_str().unwrap().to_owned();
            assert_eq!(
                envelope["data"],
                json!({
                    "actorKind": "human",
                    "change": "revoked",
                    "documentId": document,
                    "expiresAt": expiries[&grant],
                    "grantId": grant,
                    "versionId": version,
                })
            );
            assert_eq!(
                envelope["subject"],
                json!({
                    "recordReference": format!("/v1/document-grants/{grant}"),
                    "recordRevision": 2,
                })
            );
            grant
        })
        .collect::<Vec<_>>();
    reported.sort();
    active.sort();
    assert_eq!(reported, active, "one event per grant the removal revoked");

    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    assert_eq!(
        captured(&deployment).await.len(),
        after.len(),
        "a repeated removal reports nothing"
    );
}

#[tokio::test]
async fn a_rolled_back_removal_captures_nothing() {
    let deployment = deployment(STARTER_PROJECT).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 13).await;
    assert_eq!(prepared.verify_due().await, 1);
    for grantee in ["reader-one", "reader-two"] {
        assert_eq!(
            api.grant(CITIZEN, &document, &version, grantee, None)
                .await
                .status,
            201
        );
    }
    let before = captured(&deployment).await.len();

    fail_commits_on(&deployment, "documents_grants").await;
    assert_eq!(api.erase(CITIZEN, &document).await.status, 503);
    allow_commits_on(&deployment, "documents_grants").await;
    let active: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants WHERE revoked_at IS NULL")
        .await;
    assert_eq!(active, 2, "the removal rolled back");
    let removed: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents WHERE removal_requested_at IS NOT NULL")
        .await;
    assert_eq!(removed, 0);
    assert_eq!(captured(&deployment).await.len(), before);
}

/// Install a deferred constraint trigger that fails the commit of any
/// transaction touching `table`, after every statement in it, captures
/// included, has run.
async fn fail_commits_on(deployment: &Deployment, table: &str) {
    deployment
        .execute(&format!(
            "CREATE FUNCTION documents_test_refuse_commit() RETURNS trigger
                 LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'the test refuses this commit'; END $$;
             CREATE CONSTRAINT TRIGGER documents_test_refuse_commit
                 AFTER INSERT OR UPDATE ON {table}
                 DEFERRABLE INITIALLY DEFERRED
                 FOR EACH ROW EXECUTE FUNCTION documents_test_refuse_commit();"
        ))
        .await;
}

async fn allow_commits_on(deployment: &Deployment, table: &str) {
    deployment
        .execute(&format!(
            "DROP TRIGGER documents_test_refuse_commit ON {table};
             DROP FUNCTION documents_test_refuse_commit();"
        ))
        .await;
}

#[tokio::test]
async fn a_rolled_back_transition_captures_nothing() {
    let deployment = deployment(STARTER_PROJECT).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 6).await;

    // The verdict and its capture run; the commit is refused.
    fail_commits_on(&deployment, "documents_versions").await;
    prepared.verify_due().await;
    let state: String = deployment
        .scalar("SELECT verification_state FROM documents_versions")
        .await;
    assert_eq!(state, "pending", "the verdict rolled back");
    assert_eq!(delivery_count(&deployment).await, 0);
    assert!(captured(&deployment).await.is_empty());
    allow_commits_on(&deployment, "documents_versions").await;

    // The job is retried and its committed verdict captures exactly once.
    deployment
        .execute(
            "UPDATE documents_verification_jobs
                SET state = 'pending', next_attempt_at = now(), attempt_started_at = NULL,
                    lease_expires_at = NULL, lease_token = NULL",
        )
        .await;
    prepared.verify_due().await;
    assert_eq!(delivery_count(&deployment).await, 1);

    fail_commits_on(&deployment, "documents_grants").await;
    let refused = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    assert_eq!(refused.status, 503);
    let grants: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(grants, 0);
    assert_eq!(
        delivery_count(&deployment).await,
        1,
        "a refused issue captures nothing"
    );
    allow_commits_on(&deployment, "documents_grants").await;
}

/// A capture that cannot commit takes its transition down with it: the
/// refusal is raised by the delivery row itself, after the transition's
/// own writes succeeded, and each transition is found as it was before.
#[tokio::test]
async fn a_capture_that_cannot_commit_rolls_its_transition_back() {
    const DELIVERIES: &str = "registry_webhook_deliveries";
    let deployment = deployment(STARTER_PROJECT).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 15).await;

    fail_commits_on(&deployment, DELIVERIES).await;
    prepared.verify_due().await;
    allow_commits_on(&deployment, DELIVERIES).await;
    let state: String = deployment
        .scalar("SELECT verification_state FROM documents_versions")
        .await;
    assert_eq!(state, "pending", "the verdict rolled back with its capture");
    assert_eq!(delivery_count(&deployment).await, 0);
    deployment
        .execute(
            "UPDATE documents_verification_jobs
                SET state = 'pending', next_attempt_at = now(), attempt_started_at = NULL,
                    lease_expires_at = NULL, lease_token = NULL",
        )
        .await;
    prepared.verify_due().await;
    assert_eq!(delivery_count(&deployment).await, 1);

    fail_commits_on(&deployment, DELIVERIES).await;
    let refused = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    allow_commits_on(&deployment, DELIVERIES).await;
    assert_eq!(refused.status, 503);
    let grants: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(grants, 0, "the issue rolled back with its capture");

    let issued = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    assert_eq!(issued.status, 201);
    let grant = issued.json()["id"].as_str().unwrap().to_owned();
    fail_commits_on(&deployment, DELIVERIES).await;
    let refused = api.revoke(CITIZEN, &grant).await;
    let removal = api.erase(CITIZEN, &document).await;
    allow_commits_on(&deployment, DELIVERIES).await;
    assert_eq!(refused.status, 503);
    assert_eq!(removal.status, 503);
    let active: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants WHERE revoked_at IS NULL")
        .await;
    assert_eq!(active, 1, "the revocation and the removal rolled back");
    let removed: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents WHERE removal_requested_at IS NOT NULL")
        .await;
    assert_eq!(removed, 0);
    assert_eq!(delivery_count(&deployment).await, 2);
}

#[tokio::test]
async fn delivery_refuses_a_posture_mismatch_without_sending() {
    let receiver = MockServer::start().await;
    let mut deployment = deployment(STARTER_PROJECT).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    upload(&api, 7).await;
    assert_eq!(prepared.verify_due().await, 1);
    deployment
        .execute("UPDATE documents_activations SET posture = 'production'")
        .await;
    assert!(matches!(
        prepared.deliver_hooks_once().await,
        Err(DeliveryError::Unavailable)
    ));
    assert!(receiver.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_posture_transition_updates_hook_response_policy_with_the_database_fence_intact() {
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(
            ResponseTemplate::new(204).append_header("registry-posture", "production, development"),
        )
        .expect(2)
        .mount(&receiver)
        .await;
    let mut deployment = deployment(STARTER_PROJECT).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, _) = upload(&api, 7).await;
    assert_eq!(prepared.verify_due().await, 1);
    let stored: Vec<u8> = deployment
        .scalar("SELECT payload FROM registry_outbox")
        .await;

    let production = registry_platform_config::declared_from(Some("production"), None).unwrap();
    let prepared = prepared.with_declared_posture(production);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::RetryScheduled
    );
    let pending: String = deployment
        .scalar("SELECT state FROM registry_webhook_delivery_state")
        .await;
    assert_eq!(pending, "pending");
    let audit = hook_delivery_entries(&deployment);
    assert_eq!(audit[1]["record"]["outcome"], "destination-policy-refused");
    let activation: String = deployment
        .scalar("SELECT posture FROM documents_activations")
        .await;
    assert_eq!(activation, "development");
    // Every delivery is captured for operator replay, so a dead letter
    // keeps its payload until an operator replays or discards it.
    let replayable: bool = deployment
        .scalar("SELECT operator_replay FROM registry_webhook_deliveries")
        .await;
    assert!(replayable);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Idle
    );
    deployment
        .execute("UPDATE registry_webhook_delivery_state SET next_attempt_at = now()")
        .await;

    let prepared = prepared.with_declared_posture(support::TEST_POSTURE);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    let requests = receiver.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_signed_delivery(request, &stored, &[HOOK_KEY.as_bytes()]);
    }
    let read = Api::new(&prepared).read(CITIZEN, &document).await;
    assert_eq!(read.json()["version"]["status"], "ready");
}

#[tokio::test]
async fn production_restart_delivers_a_development_capture_unchanged() {
    const HTTP_VERIFIER: &str = "contentVerification:\n  type: http\n  url: http://127.0.0.1:9/verify\n  authorizationRef: secret:file/verifier-token\n  policyId: documents-default\n";
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(ResponseTemplate::new(204).append_header("registry-posture", "development"))
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount(&receiver)
        .await;
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(ResponseTemplate::new(204))
        .with_priority(2)
        .expect(1)
        .mount(&receiver)
        .await;
    let mut deployment = Deployment::new(DATABASE_STORAGE, HTTP_VERIFIER).await;
    deployment.secret("verifier-token", "synthetic-verifier-token");
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    deployment.migrate().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    upload(&api, 7).await;
    assert_eq!(prepared.verify_due().await, 1);
    let events = captured(&deployment).await;
    assert!(events[0].2.get("posture").is_none());
    let stored: Vec<u8> = deployment
        .scalar("SELECT payload FROM registry_outbox")
        .await;
    drop(api);
    drop(prepared);
    // Move the test activation to production while retaining the captured row.
    deployment
        .execute("UPDATE documents_activations SET posture = 'production'")
        .await;
    let production = registry_platform_config::declared_from(Some("production"), None).unwrap();
    let prepared = prepare_with_verifier(&deployment.runtime, verifier, production)
        .await
        .unwrap();
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::RetryScheduled
    );
    deployment
        .execute("UPDATE registry_webhook_delivery_state SET next_attempt_at = now()")
        .await;
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Idle
    );
    let requests = receiver.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_signed_delivery(request, &stored, &[HOOK_KEY.as_bytes()]);
    }
}

#[tokio::test]
async fn delivery_sends_the_signed_envelope_and_refuses_a_returned_proposal() {
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            r#"{"answer":"proposal","document":{"operation":"erase"}}"#,
            "application/json",
        ))
        .expect(1)
        .mount(&receiver)
        .await;
    const PREVIOUS_KEY: &str = "documents-test-previous-key-not-a-secret\n";
    let mut deployment = deployment(STARTER_PROJECT).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    deployment.secret("previous-hook-key", PREVIOUS_KEY);
    let runtime = std::fs::read_to_string(&deployment.runtime).unwrap();
    let runtime = runtime.replace(
        "hmacSha256KeyRef: secret:file/hook-key",
        "hmacSha256KeyRef: secret:file/hook-key\n      previousHmacSha256KeyRef: secret:file/previous-hook-key",
    );
    std::fs::write(&deployment.runtime, runtime).unwrap();
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, _) = upload(&api, 7).await;
    assert_eq!(prepared.verify_due().await, 1);
    let stored: Vec<u8> = deployment
        .scalar("SELECT payload FROM registry_outbox")
        .await;

    drop(api);
    drop(prepared);
    let (prepared, api) = start(&deployment, &verifier).await;

    let outcome = prepared
        .deliver_hooks_once()
        .await
        .expect("the delivery completes");
    assert_eq!(outcome, DeliveryOutcome::Delivered);
    assert_eq!(
        prepared.deliver_hooks_once().await.expect("an idle pass"),
        DeliveryOutcome::Idle
    );

    let requests = receiver.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_signed_delivery(
        &requests[0],
        &stored,
        &[HOOK_KEY.as_bytes(), PREVIOUS_KEY.as_bytes()],
    );

    let state = deployment
        .admin
        .query_one(
            &format!(
                "SELECT state, attempt, proposal_disposition, proposal_code
                   FROM {}.registry_webhook_delivery_state",
                deployment.schema
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(state.get::<_, String>(0), "delivered");
    assert_eq!(state.get::<_, i16>(1), 1);
    assert_eq!(
        state.get::<_, Option<String>>(2).as_deref(),
        Some("refused")
    );
    assert_eq!(
        state.get::<_, Option<String>>(3).as_deref(),
        Some("documents.hook.proposal-unsupported")
    );

    // The proposal changed nothing about the document.
    let read = api.read(CITIZEN, &document).await;
    assert_eq!(read.json()["version"]["status"], "ready");

    let audit = hook_delivery_entries(&deployment);
    assert_eq!(audit.len(), 2, "an attempt entry and its terminal entry");
    assert_eq!(audit[0]["phase"], "request");
    assert_eq!(audit[1]["phase"], "response");
    assert_eq!(audit[1]["correlation"], audit[0]["correlation"]);
    assert_eq!(audit[1]["record"]["outcome"], "delivered");
}

#[tokio::test]
async fn a_failing_destination_is_retried_then_dead_lettered_without_touching_the_transition() {
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(ResponseTemplate::new(503))
        .expect(3)
        .mount(&receiver)
        .await;
    let mut deployment = deployment(STARTER_PROJECT).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, _) = upload(&api, 8).await;
    assert_eq!(prepared.verify_due().await, 1);
    let stored: Vec<u8> = deployment
        .scalar("SELECT payload FROM registry_outbox")
        .await;

    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::RetryScheduled
    );
    let (state, attempt): (String, i16) = {
        let row = deployment
            .admin
            .query_one(
                &format!(
                    "SELECT state, attempt FROM {}.registry_webhook_delivery_state",
                    deployment.schema
                ),
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!((state.as_str(), attempt), ("pending", 1));
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Idle,
        "the retry waits for its backoff"
    );

    deployment
        .execute("UPDATE registry_webhook_delivery_state SET next_attempt_at = now()")
        .await;
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::DeadLettered,
        "the deployed budget allows two attempts"
    );
    let state: String = deployment
        .scalar("SELECT state FROM registry_webhook_delivery_state")
        .await;
    assert_eq!(state, "dead-lettered");

    let row = deployment
        .admin
        .query_one(
            &format!(
                "SELECT event_id, compiled_delivery_id, generation
                   FROM {}.registry_webhook_delivery_state",
                deployment.schema
            ),
            &[],
        )
        .await
        .unwrap();
    let compiled_delivery_id: String = row.get(1);
    let generation: i64 = row.get(2);
    assert_eq!(
        prepared
            .replay_hook_for_test(row.get(0), &compiled_delivery_id, generation)
            .await
            .expect("the shared operator replay reopens the dead letter"),
        generation + 1
    );
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::RetryScheduled
    );
    let requests = receiver.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_signed_delivery(request, &stored, &[HOOK_KEY.as_bytes()]);
    }

    // The version the event reports stays ready throughout.
    let read = api.read(CITIZEN, &document).await;
    assert_eq!(read.json()["version"]["status"], "ready");
}

#[tokio::test]
async fn an_unreachable_destination_never_blocks_a_transition() {
    // The default binding points at a loopback port nothing listens on.
    let deployment = deployment(STARTER_PROJECT).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 9).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::RetryScheduled
    );
    let issued = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    assert_eq!(issued.status, 201);
    assert_eq!(delivery_count(&deployment).await, 2);
}

#[tokio::test]
async fn startup_reports_invalid_hook_key_bytes_after_the_offline_reference_check() {
    let mut deployment = deployment(STARTER_PROJECT).await;
    let key = format!("{}\n", "x".repeat(64));
    deployment.secret("hook-key", &key);

    let offline = registry_documents::config::check_runtime_file_with_posture(
        &deployment.runtime,
        false,
        None,
        support::TEST_POSTURE,
    );
    assert!(
        !offline.report.has_errors(),
        "the offline check accepts the reference"
    );

    let message = hook_key_startup_refusal(&deployment).await;
    for detail in [
        "destinations.hooks.owning-system-events.hmacSha256KeyRef",
        "65 bytes",
        "trailing newline: true",
        "Supply 32 to 64 exact key bytes.",
    ] {
        assert!(message.contains(detail), "{message}");
    }
    assert!(!message.contains(&key[..64]));
}

#[tokio::test]
async fn startup_reports_an_empty_hook_key_file() {
    let mut deployment = deployment(STARTER_PROJECT).await;
    deployment.secret("hook-key", "");

    let message = hook_key_startup_refusal(&deployment).await;
    assert_eq!(
        message,
        "destinations.hooks.owning-system-events.hmacSha256KeyRef: the referenced secret value is invalid. Store a non-empty value of at most 64 KiB, without NUL bytes unless the secret is a binary key."
    );
}

async fn hook_key_startup_refusal(deployment: &Deployment) -> String {
    match prepare_with_posture(&deployment.runtime, support::TEST_POSTURE).await {
        Err(RuntimeError::HookActivation(error)) => error.to_string(),
        Err(error) => panic!("expected a hook signing key refusal, got {error}"),
        Ok(_) => panic!("startup accepted invalid hook key bytes"),
    }
}

#[tokio::test]
async fn startup_refuses_a_project_hook_whose_destination_is_not_bound() {
    let project = STARTER_PROJECT.replace(
        "destinationId: owning-system-events",
        "destinationId: unbound-events",
    );
    let deployment = deployment(&project).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let error = prepare_with_verifier(&deployment.runtime, verifier, support::TEST_POSTURE)
        .await
        .expect_err("an unbound hook destination refuses startup");
    let message = error.to_string();
    assert!(
        message.contains("documents.runtime.unbound-hook-destination"),
        "{message}"
    );
    // The refusal is the positioned report
    // `documentsctl check PROJECT --runtime-config FILE` gives for the same
    // files: one diagnostic at `/destinations/hooks`, on its line of the
    // runtime document.
    let RuntimeError::ConfigurationRefused(report) = &error else {
        panic!("a positioned configuration refusal, not {message}");
    };
    let findings: Vec<_> = report
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == registry_platform_yaml::Severity::Error)
        .collect();
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].code,
        "documents.runtime.unbound-hook-destination"
    );
    assert_eq!(findings[0].path, "/destinations/hooks");
    let source = findings[0]
        .source
        .as_ref()
        .expect("the diagnostic names its file");
    assert_eq!(source.file, deployment.runtime.display().to_string());
    assert!(source.line.is_some(), "{message}");
}

/// The binding digest v0.60.0 stored for a delivery captured under the
/// fixture's destination: `UNREACHABLE_HOOKS_URL`, 1000 ms, 2 attempts. It is
/// written here and never computed, so a build that records or reads those
/// rows differently fails.
const BINDING_CAPTURED_BY_V0600: &str =
    "sha256:24d6bec8b723ef4985e0ed57c1b06da047c0d063b40f9701007ac5cbb80c2f83";

/// The `(state, attempt)` of the one retained delivery, whose captured
/// binding is still the one v0.60.0 stored.
async fn delivery_from_v0600(deployment: &Deployment) -> (String, i16) {
    let row = deployment
        .admin
        .query_one(
            &format!(
                "SELECT state.state, state.attempt, delivery.destination_binding_digest
                   FROM {schema}.registry_webhook_delivery_state AS state
                   JOIN {schema}.registry_webhook_deliveries AS delivery
                     USING (event_id, compiled_delivery_id)
                  ORDER BY delivery.created_at LIMIT 1",
                schema = deployment.schema
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(2), BINDING_CAPTURED_BY_V0600);
    (row.get(0), row.get(1))
}

/// What a runtime logs while it prepares, read by the thread that runs it.
#[derive(Clone, Default)]
struct StartupLog(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for StartupLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Start the runtime and return it with every warning it logged on the way.
async fn start_logged(
    deployment: &Deployment,
    verifier: &Arc<FakeVerifier>,
) -> (Prepared, Api, String) {
    let log = StartupLog::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let (prepared, api) = start(deployment, verifier).await;
    drop(guard);
    let logged = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (prepared, api, logged)
}

async fn accepting_receiver() -> MockServer {
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&receiver)
        .await;
    receiver
}

#[tokio::test]
async fn a_destination_changed_under_a_pending_delivery_is_blocked_and_startup_serves() {
    let mut deployment = deployment(STARTER_PROJECT).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    upload(&api, 10).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(
        delivery_from_v0600(&deployment).await,
        ("pending".to_owned(), 0)
    );
    drop((prepared, api));

    // Changing the URL in place starts, names what is blocked and why, and
    // sends the captured event to nobody.
    let moved = accepting_receiver().await;
    let moved_url = format!("{}/document-events", moved.uri());
    deployment.bind_hooks(&moved_url);
    let (prepared, api, logged) = start_logged(&deployment, &verifier).await;
    let blocked = logged
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|line| line["fields"]["error_code"] == "hooks.delivery.retained_blocked")
        .unwrap_or_else(|| panic!("startup reports the blocked delivery: {logged}"));
    let fields = &blocked["fields"];
    assert_eq!(fields["reason"], "destination-binding-refused");
    assert_eq!(fields["logical_destination_id"], "owning-system-events");
    assert_eq!(fields["unfinished"], 1);
    assert_eq!(fields["dead_lettered"], 0);
    assert!(
        !logged.contains("document-events"),
        "no URL is logged: {logged}"
    );
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Idle
    );
    assert_eq!(
        delivery_from_v0600(&deployment).await,
        ("pending".to_owned(), 0)
    );

    // An event captured now goes to the moved receiver, past the blocked one.
    upload(&api, 11).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    assert_eq!(moved.received_requests().await.unwrap().len(), 1);
    drop((prepared, api));

    // Restored, the captured recipient is tried again with every attempt.
    deployment.bind_hooks(UNREACHABLE_HOOKS_URL);
    let (prepared, api, logged) = start_logged(&deployment, &verifier).await;
    assert!(!logged.contains("retained_blocked"), "{logged}");
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::RetryScheduled
    );
    deployment
        .execute(
            "UPDATE registry_webhook_delivery_state SET next_attempt_at = now()
              WHERE state = 'pending'",
        )
        .await;
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::DeadLettered
    );
    drop((prepared, api));

    // A dead letter for the old recipient is reported too. A replay cannot
    // send it to the new one, and an operator can still discard it.
    deployment.bind_hooks(&moved_url);
    let (prepared, api, logged) = start_logged(&deployment, &verifier).await;
    assert!(logged.contains("\"dead_lettered\":1"), "{logged}");
    let (event, delivery): (uuid::Uuid, String) = {
        let row = deployment
            .admin
            .query_one(
                &format!(
                    "SELECT event_id, compiled_delivery_id
                       FROM {}.registry_webhook_delivery_state
                      WHERE state = 'dead-lettered'",
                    deployment.schema
                ),
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    let act = |action: &'static str| {
        let path = format!("/v1/operator/hook-deliveries/{event}/{delivery}/{action}");
        let api = &api;
        async move {
            api.send_json(
                support::operator::OPERATOR,
                axum::http::Method::POST,
                &path,
                Some(action),
                &json!({"expectedGeneration": 1, "reasonCode": "destination-retired"}),
            )
            .await
        }
    };
    assert_eq!(act("replay").await.status, 503);
    assert_eq!(
        delivery_from_v0600(&deployment).await.0,
        "dead-lettered".to_owned()
    );
    let discarded = act("discard").await;
    assert_eq!(
        discarded.status,
        200,
        "{}",
        String::from_utf8_lossy(&discarded.body)
    );
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Idle
    );
    assert_eq!(moved.received_requests().await.unwrap().len(), 1);
    drop((prepared, api));
    let (_prepared, _api, logged) = start_logged(&deployment, &verifier).await;
    assert!(!logged.contains("retained_blocked"), "{logged}");
}

#[tokio::test]
async fn a_changed_delivery_budget_still_sends_what_was_captured_before_it() {
    let receiver = accepting_receiver().await;
    let mut deployment = deployment(STARTER_PROJECT).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    upload(&api, 12).await;
    assert_eq!(prepared.verify_due().await, 1);
    drop((prepared, api));

    deployment.budget_hooks(2500, 5);
    let (prepared, _api, logged) = start_logged(&deployment, &verifier).await;
    assert!(!logged.contains("retained_blocked"), "{logged}");
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    assert_eq!(receiver.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_split_runtime_role_captures_and_delivers_under_its_own_grants() {
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&receiver)
        .await;
    let mut deployment =
        Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, STARTER_PROJECT).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));

    // A runtime login role with no authority of its own over the schema.
    let role = format!("wp6doc_runtime_{}", uuid::Uuid::new_v4().simple());
    deployment
        .admin
        .batch_execute(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD 'documents-test' NOSUPERUSER NOCREATEDB NOCREATEROLE"
        ))
        .await
        .unwrap();
    let mut limited = url::Url::parse(&support::database_url()).unwrap();
    limited.set_username(&role).unwrap();
    limited.set_password(Some("documents-test")).unwrap();
    limited
        .query_pairs_mut()
        .append_pair("options", &format!("-csearch_path={}", deployment.schema));
    deployment.secret("runtime-database-url", limited.as_str());
    let scoped = {
        let base = support::database_url();
        let separator = if base.contains('?') { '&' } else { '?' };
        format!(
            "{base}{separator}options=-csearch_path%3D{}",
            deployment.schema
        )
    };
    deployment.secret("migration-database-url", &scoped);
    let config = registry_documents::config::RuntimeConfig::load_with_posture(
        &deployment.runtime,
        support::TEST_POSTURE,
    )
    .expect("the test runtime document loads");
    let applied = registry_documents::runtime::apply_activation(
        &config,
        &registry_documents::activation::ApplyRequest::default(),
    )
    .await
    .expect("the migration credential applies");
    assert_eq!(
        applied.activation.role_mode,
        registry_platform_activation::RoleMode::Split
    );

    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 10).await;
    assert_eq!(prepared.verify_due().await, 1);
    let issued = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    assert_eq!(issued.status, 201);
    assert_eq!(delivery_count(&deployment).await, 2);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
}

/// The `(state, event)` of every retained delivery, ordered by event.
async fn retained_deliveries(deployment: &Deployment) -> Vec<(String, String)> {
    let rows = deployment
        .admin
        .query(
            &format!(
                "SELECT state.state, state.event_id::text
                   FROM {schema}.registry_webhook_delivery_state AS state
                   JOIN {schema}.registry_webhook_deliveries AS delivery
                     USING (event_id, compiled_delivery_id)
                   JOIN {schema}.registry_outbox AS outbox USING (event_id)
                  ORDER BY state.event_id",
                schema = deployment.schema
            ),
            &[],
        )
        .await
        .expect("read the retained deliveries");
    rows.iter().map(|row| (row.get(0), row.get(1))).collect()
}

async fn latest_event(deployment: &Deployment) -> String {
    deployment
        .scalar("SELECT event_id::text FROM registry_outbox ORDER BY created_at DESC LIMIT 1")
        .await
}

#[tokio::test]
async fn the_cleanup_pass_prunes_terminal_hook_metadata_only_past_the_retention_horizon() {
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&receiver)
        .await;
    let mut deployment = deployment(STARTER_PROJECT).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;

    // Two delivered events: one aged past the horizon, one inside it.
    upload(&api, 21).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    let aged = latest_event(&deployment).await;
    upload(&api, 22).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    let recent = latest_event(&deployment).await;

    // A dead letter that still holds its payload, so it stays replayable.
    receiver.reset().await;
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&receiver)
        .await;
    upload(&api, 23).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::RetryScheduled
    );
    deployment
        .execute(
            "UPDATE registry_webhook_delivery_state SET next_attempt_at = now()
              WHERE state = 'pending'",
        )
        .await;
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::DeadLettered
    );
    let replayable = latest_event(&deployment).await;

    // A pending delivery, never attempted.
    upload(&api, 24).await;
    assert_eq!(prepared.verify_due().await, 1);
    let pending = latest_event(&deployment).await;

    // The starter deployment keeps receipts and hook payloads for seven
    // days, so the metadata horizon is seven days. Every delivery but the
    // recent one is aged past it.
    deployment
        .execute(&format!(
            "UPDATE registry_webhook_delivery_state
                SET updated_at = now() - interval '8 days',
                    delivered_at = CASE WHEN delivered_at IS NULL THEN NULL
                                        ELSE now() - interval '8 days' END,
                    dead_lettered_at = CASE WHEN dead_lettered_at IS NULL THEN NULL
                                            ELSE now() - interval '8 days' END
              WHERE event_id <> '{recent}'"
        ))
        .await;
    deployment
        .execute(&format!(
            "UPDATE registry_webhook_delivery_state
                SET updated_at = now() - interval '6 days',
                    delivered_at = now() - interval '6 days'
              WHERE event_id = '{recent}'"
        ))
        .await;

    let pass = prepared.cleanup_pass().await.expect("a cleanup pass");
    assert_eq!(pass.pruned_hook_deliveries, 1);
    let mut expected = vec![
        ("delivered".to_owned(), recent),
        ("dead-lettered".to_owned(), replayable),
        ("pending".to_owned(), pending),
    ];
    expected.sort_by(|left, right| left.1.cmp(&right.1));
    assert_eq!(retained_deliveries(&deployment).await, expected);
    let outbox: i64 = deployment
        .scalar(&format!(
            "SELECT count(*) FROM registry_outbox WHERE event_id = '{aged}'"
        ))
        .await;
    assert_eq!(outbox, 0, "the pruned delivery's event leaves the outbox");

    // A second pass finds nothing more to prune.
    assert_eq!(
        prepared
            .cleanup_pass()
            .await
            .expect("a cleanup pass")
            .pruned_hook_deliveries,
        0
    );
}

/// Start `deployment` against a receiver that accepts every delivery,
/// deliver one ready event, and return it with the runtime that sent it.
async fn one_delivered_event(deployment: &mut Deployment) -> (Prepared, Api, MockServer, String) {
    let receiver = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&receiver)
        .await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(deployment, &verifier).await;
    upload(&api, 31).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    let event = latest_event(deployment).await;
    (prepared, api, receiver, event)
}

/// Age the delivered event's metadata to `days` days old.
async fn age_delivery(deployment: &Deployment, event: &str, days: u32) {
    deployment
        .execute(&format!(
            "UPDATE registry_webhook_delivery_state
                SET updated_at = now() - interval '{days} days',
                    delivered_at = now() - interval '{days} days'
              WHERE event_id = '{event}'"
        ))
        .await;
}

#[tokio::test]
async fn the_hook_metadata_horizon_is_the_longer_of_the_two_retention_values() {
    for (receipts, payloads) in [(1, 3), (3, 1)] {
        let mut deployment = deployment(STARTER_PROJECT).await;
        deployment.configure(&format!(
            "retention:\n  receiptRetentionDays: {receipts}\n  hookPayloadRetentionDays: {payloads}\n"
        ));
        let (prepared, _api, _receiver, event) = one_delivered_event(&mut deployment).await;

        // Two days old: past the shorter value, inside the longer one.
        age_delivery(&deployment, &event, 2).await;
        let pass = prepared.cleanup_pass().await.expect("a cleanup pass");
        assert_eq!(
            pass.pruned_hook_deliveries, 0,
            "receipts {receipts} days, payloads {payloads} days"
        );
        assert_eq!(
            retained_deliveries(&deployment).await,
            [("delivered".to_owned(), event.clone())]
        );

        // Four days old: past both.
        age_delivery(&deployment, &event, 4).await;
        let pass = prepared.cleanup_pass().await.expect("a cleanup pass");
        assert_eq!(pass.pruned_hook_deliveries, 1);
        assert!(retained_deliveries(&deployment).await.is_empty());
    }
}

#[tokio::test]
async fn hook_metadata_is_pruned_while_erasure_is_paused() {
    let mut deployment = deployment(STARTER_PROJECT).await;
    deployment.set_erasure("paused");
    let (prepared, _api, _receiver, event) = one_delivered_event(&mut deployment).await;
    age_delivery(&deployment, &event, 8).await;

    let pass = prepared.cleanup_pass().await.expect("a cleanup pass");
    assert_eq!(pass.pruned_hook_deliveries, 1);
    assert!(retained_deliveries(&deployment).await.is_empty());
}

#[tokio::test]
async fn a_failed_hook_prune_still_arms_a_due_erasure_in_the_same_pass() {
    let deployment = deployment(STARTER_PROJECT).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, 32).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    deployment
        .execute(&format!(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second'
              WHERE version_id = '{version}'"
        ))
        .await;

    // With the delivery state table out of reach every prune fails.
    deployment
        .execute(
            "ALTER TABLE registry_webhook_delivery_state
               RENAME TO documents_test_hidden_delivery_state",
        )
        .await;
    let error = prepared
        .cleanup_pass()
        .await
        .expect_err("the failed prune fails the pass");
    assert!(
        matches!(error, CleanupError::HookRetention(_)),
        "the pass reports the prune: {error}"
    );
    let armed: i64 = deployment
        .scalar(&format!(
            "SELECT count(*) FROM documents_erasure_jobs WHERE version_id = '{version}'"
        ))
        .await;
    assert_eq!(
        armed, 1,
        "the due erasure is armed despite the failed prune"
    );

    // Once the table is back the next pass prunes again and arms nothing twice.
    deployment
        .execute(
            "ALTER TABLE documents_test_hidden_delivery_state
               RENAME TO registry_webhook_delivery_state",
        )
        .await;
    let pass = prepared.cleanup_pass().await.expect("a cleanup pass");
    assert_eq!(pass.armed_erasures, 0);
}
