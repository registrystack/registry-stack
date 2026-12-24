//! Signed source changes reaching credential status over a real ledger,
//! through the HTTP router.
//!
//! Each test starts the status-issuing runtime of the issuance tests with a
//! source-change mapping on the adult-status requirement and one hook source,
//! issues a credential over HTTP, then posts Standard Webhooks deliveries to
//! `POST /status/v1/source-changes` and reads the ledger, the published list,
//! the audit journal and the captured logs. Hooks carry the issuance tests'
//! selector values and record identifier, so every test can search for them.

use super::status_issuance::{
    administrator, assert_no_canary, entry_of, holder_thumbprints, issue, ledger_text,
    mount_canary_source, relying_party_reads, status_acceptance, status_database_url, status_of,
    transition, BIRTH_DATE, FAMILY_NAME, GIVEN_NAME, RECORD_CANARY,
};
use super::*;

use registry_evidence_verifier::status_list::StatusOutcome;
use registry_platform_crypto::delivery_signature::{self, DeliveryKey, DeliveryKeys};

use crate::status::{
    AllocationFields, CredentialMembers, EntryStatus, MappingVersion, SourceRead, StatusSubject,
    PURGE_BATCH_ROWS,
};
use crate::status_source_changes::IgnoredChange;

const ROUTE: &str = "/status/v1/source-changes";
const PUBLISHER: &str = "https://registry.example.org";
const HOOK_KEY: &str = "status-hook-key-32-bytes-minimum-value!";
const OTHER_KEY: &str = "another-hook-key-32-bytes-minimum-value";
const REQUIREMENT: &str = "urn:example:fixture:requirement:adult-status:v1";
const PACKAGE_REVISION: &str =
    "sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";
/// The client the deployment admits to the operator routes, declared human.
const OPERATOR_CLIENT: &str = "status-operator-console";
/// The record reference the hook subjects carry: never stored anywhere.
const RECORD_REFERENCE: &str =
    "hmac-sha256:c4a7b0f3e1d2c5b6a7f8e9d0c1b2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0";

/// The status-issuing deployment with a source-change mapping from
/// [`PUBLISHER`] on adult-status, the hook source that binds its key, and
/// [`OPERATOR_CLIENT`] admitted to the operator routes and declared human.
async fn source_change_acceptance(database_url: &str) -> PreparedAcceptance {
    let prepared = status_acceptance(database_url).await;
    make_writable(&prepared.bundle_root);
    mutate_acceptance_configuration(
        &prepared.bundle_root.join("evidence.yaml"),
        |configuration| {
            let issuer = &mut configuration["authentication"]["oidc"]["issuers"]["primary"];
            issuer["allowedClients"] = json!(["evidence-task-agent", OPERATOR_CLIENT]);
            issuer["clientActorKinds"] = json!({ OPERATOR_CLIENT: "human" });
            let requirement = configuration_requirement_mut(configuration, "adult-status");
            requirement["credentialStatus"] = json!({"sourceChanges": {
                "publisher": PUBLISHER,
                "mappingVersion": 1,
                "recordType": "person",
                "fields": {
                    "given_name": "givenName",
                    "family_name": "familyName",
                    "birth_date": "birthDate"
                },
                "statusField": "status",
                "statusValues": {
                    "active": "valid",
                    "paused": "suspended",
                    "withdrawn": "revoked"
                }
            }});
        },
    );
    regenerate_discovery_description(&prepared.bundle_root);
    refresh_package_envelope(&prepared.bundle_root);
    make_read_only(&prepared.bundle_root);
    write_secret(
        &prepared.temporary.path().join("secrets"),
        "status-hook-key",
        HOOK_KEY,
    );
    make_file_writable(&prepared.runtime_path);
    let mut runtime = fs::read_to_string(&prepared.runtime_path).expect("runtime file reads");
    runtime.push_str(&format!(
        "  hookSources:\n    - publisher: {PUBLISHER}\n      hmacSha256KeyRef: secret:file/status-hook-key\n  operatorClients:\n    - {OPERATOR_CLIENT}\n"
    ));
    fs::write(&prepared.runtime_path, runtime).expect("runtime file is written");
    make_file_read_only(&prepared.runtime_path);
    prepared
}

/// The hook's capture time: now, at a whole second plus 123 milliseconds,
/// which the envelope's normalized time spelling writes as `.123`.
fn hook_time(offset_seconds: i64) -> chrono::DateTime<Utc> {
    let now = Utc::now().timestamp() + offset_seconds;
    chrono::DateTime::from_timestamp(now, 123_000_000).expect("a valid instant")
}

/// One record change as a publisher sends it.
struct Hook {
    id: String,
    source: String,
    time: chrono::DateTime<Utc>,
    subject: Value,
    data: Value,
}

impl Hook {
    fn record(revision: i64, trigger: &str, values: Value) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            source: PUBLISHER.to_owned(),
            time: hook_time(0),
            subject: json!({"recordReference": RECORD_REFERENCE, "recordRevision": revision}),
            data: json!({
                "recordType": "person",
                "recordId": RECORD_CANARY,
                "revision": revision,
                "trigger": trigger,
                "packageRevision": PACKAGE_REVISION,
                "values": values
            }),
        }
    }

    /// The canonical envelope bytes.
    fn body(&self) -> Vec<u8> {
        let envelope = json!({
            "causation": {"hop": 0, "root": self.id},
            "data": self.data,
            "dataschema": "urn:example:event-schema:person:changed",
            "id": self.id,
            "source": self.source,
            "subject": self.subject,
            "time": self.time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "type": "person.changed"
        });
        registry_platform_crypto::canonicalize_json(&envelope).expect("the envelope canonicalizes")
    }
}

/// The canary subject's projected values with `status`.
fn canary_values(status: Value) -> Value {
    json!({
        "givenName": GIVEN_NAME,
        "familyName": FAMILY_NAME,
        "birthDate": BIRTH_DATE,
        "status": status
    })
}

fn keys(key: &str) -> DeliveryKeys {
    DeliveryKeys::new(
        DeliveryKey::new(key.as_bytes()).expect("a usable key"),
        None,
    )
    .expect("one key")
}

/// Post `hook` signed with `key` at `timestamp` seconds.
async fn deliver_signed(
    http: &TestServer,
    hook: &Hook,
    key: &str,
    timestamp: i64,
) -> axum_test::TestResponse {
    let body = hook.body();
    let timestamp = u64::try_from(timestamp).expect("a positive timestamp");
    let signature = delivery_signature::sign(&keys(key), &hook.id, timestamp, &body)
        .expect("the delivery signs");
    http.post(ROUTE)
        .add_header("content-type", "application/json")
        .add_header("webhook-id", hook.id.clone())
        .add_header("webhook-timestamp", timestamp.to_string())
        .add_header("webhook-signature", signature)
        .bytes(body.into())
        .await
}

/// Post `hook` signed now with the hook source's key.
async fn deliver(http: &TestServer, hook: &Hook) -> axum_test::TestResponse {
    deliver_signed(http, hook, HOOK_KEY, Utc::now().timestamp()).await
}

/// A refused delivery answers the closed credential problem and carries no
/// bearer challenge: the sender authenticates by signature.
fn assert_unauthenticated_delivery(response: &axum_test::TestResponse) {
    assert_eq!(response.status_code(), axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(response.header("content-type"), "application/problem+json");
    let challenge = response.maybe_header("www-authenticate");
    assert!(challenge.is_none(), "{challenge:?}");
    let problem: Value = serde_json::from_str(&response.text()).expect("a problem body");
    assert_eq!(problem["code"], "auth.invalid-credential");
    assert_eq!(problem["status"], 401);
}

fn assert_no_content(response: &axum_test::TestResponse) {
    assert_eq!(
        response.status_code(),
        axum::http::StatusCode::NO_CONTENT,
        "{}",
        response.text()
    );
}

/// Issue one holder-bound SD-JWT VC for the canary subject and return its
/// status member.
async fn issue_one(http: &TestServer) -> Value {
    let response = issue(http, EVIDENCE_SD_JWT_VC_MEDIA_TYPE, batch_holder_keys(1)).await;
    response.assert_status_ok();
    status_of(&response.text())
}

async fn entry_status(runtime: &EvidenceRuntime, status: &Value) -> EntryStatus {
    let (entry, _) = entry_of(status);
    let ledger = runtime.credential_status().expect("the ledger is open");
    ledger
        .ledger()
        .entry_status(ledger.reserved(), &entry)
        .await
        .expect("the entry reads")
}

async fn transition_rows(database_url: &str) -> Vec<Value> {
    administrator(database_url)
        .await
        .query(
            "SELECT row_to_json(t)::text FROM evidence_status.transitions t ORDER BY occurred_at",
            &[],
        )
        .await
        .expect("the transitions read")
        .iter()
        .map(|row| serde_json::from_str(row.get::<_, &str>(0)).expect("a transition row"))
        .collect()
}

/// The status audit records of the journal at `path`.
fn status_audit_records(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .expect("the audit journal reads")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("an audit entry"))
        .filter(|entry| entry["schema"] == "registry.evidence.audit.status/v1")
        .map(|entry| entry["record"].clone())
        .collect()
}

fn ignored(runtime: &EvidenceRuntime, reason: IgnoredChange) -> u64 {
    runtime
        .source_change_intake()
        .expect("the intake is configured")
        .ignored(reason)
}

/// Run `body` against a fresh deployment and return the captured logs.
fn with_deployment<F, Fut>(database_url: &str, body: F) -> Vec<Value>
where
    F: FnOnce(Arc<PreparedAcceptance>, Arc<EvidenceRuntime>, TestServer) -> Fut + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let url = database_url.to_owned();
    capture_evidence_logs(move || async move {
        let prepared = source_change_acceptance(&url).await;
        mount_canary_source(&prepared.server).await;
        let runtime = Arc::new(
            EvidenceRuntime::initialize_with_authenticator(
                &prepared.runtime_path,
                authenticator_with_client_admission(
                    None,
                    Some(vec![
                        "evidence-task-agent".to_owned(),
                        OPERATOR_CLIENT.to_owned(),
                    ]),
                ),
            )
            .await
            .expect("runtime initializes"),
        );
        let http = TestServer::new(build_app(Arc::clone(&runtime)));
        // The deployment's temporary directory holds the live audit
        // journal, so it outlives the body whatever the body keeps.
        let prepared = Arc::new(prepared);
        body(Arc::clone(&prepared), runtime, http).await;
        drop(prepared);
    })
}

/// A signed hook whose mapped status is suspended suspends the live
/// credential, and the next published list shows it. The ledger records the
/// hook's provenance, the audit records the transition under `cause: hook`,
/// and neither, nor the logs, hold a selector value, the record identifier
/// or the record reference.
#[test]
fn a_signed_hook_suspends_a_live_credential_and_the_next_list_shows_it() {
    let database_url = status_database_url();
    let thumbprints = holder_thumbprints(1);
    let audit_slot = Arc::new(Mutex::new(String::new()));
    let slot = Arc::clone(&audit_slot);
    let logs = with_deployment(&database_url, move |prepared, runtime, http| async move {
        let status = issue_one(&http).await;
        runtime
            .publish_status_lists(Utc::now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            relying_party_reads(&http, &runtime, &status).await,
            StatusOutcome::Valid
        );

        let hook = Hook::record(4, "patched", canary_values(json!("paused")));
        assert_no_content(&deliver(&http, &hook).await);
        assert_eq!(
            entry_status(&runtime, &status).await,
            EntryStatus::Suspended
        );
        runtime
            .publish_status_lists(Utc::now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            relying_party_reads(&http, &runtime, &status).await,
            StatusOutcome::Suspended
        );

        let records = status_audit_records(&prepared.audit_path);
        assert_eq!(records.len(), 1, "{records:?}");
        let record = &records[0];
        assert_eq!(record["event"], "transition");
        assert_eq!(record["cause"], "hook");
        assert_eq!(record["outcome"], "applied");
        assert_eq!(record["from"], "valid");
        assert_eq!(record["to"], "suspended");
        assert_eq!(record["sourceRevision"], 4);
        assert_eq!(record["mappingVersion"], 1);
        assert_eq!(record["requirement"], REQUIREMENT);
        assert!(record.get("operator").is_none());
        assert!(record["entryReference"]
            .as_str()
            .unwrap()
            .starts_with("hmac-sha256:v"));
        *slot.lock().unwrap() =
            fs::read_to_string(&prepared.audit_path).expect("the audit journal reads");
    });
    let audit = audit_slot.lock().unwrap().clone();
    let ledger = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(ledger_text(&database_url));
    for (place, text) in [
        ("the ledger", ledger.as_str()),
        ("the audit journal", audit.as_str()),
        (
            "the logs",
            &serde_json::to_string(&logs).expect("the logs serialize"),
        ),
    ] {
        assert_no_canary(place, text, &thumbprints);
        assert!(
            !text.contains(RECORD_REFERENCE),
            "{place} holds the record reference"
        );
    }
}

/// A hook whose revision is older than, or equal to, one already applied
/// changes nothing, whatever status it maps to.
#[test]
fn a_hook_with_an_older_or_equal_revision_changes_nothing() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let active = Hook::record(5, "patched", canary_values(json!("active")));
        assert_no_content(&deliver(&http, &active).await);
        for (revision, value) in [
            (5, "paused"),
            (5, "withdrawn"),
            (4, "withdrawn"),
            (4, "paused"),
        ] {
            let hook = Hook::record(revision, "patched", canary_values(json!(value)));
            assert_no_content(&deliver(&http, &hook).await);
            assert_eq!(
                entry_status(&runtime, &status).await,
                EntryStatus::Valid,
                "revision {revision} {value}"
            );
        }
        assert_eq!(ignored(&runtime, IgnoredChange::Stale), 4);
    });
    assert!(transition_rows_blocking(&database_url).is_empty());
}

fn transition_rows_blocking(database_url: &str) -> Vec<Value> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(transition_rows(database_url))
}

/// A hook processed while a credential is being issued finds no committed
/// entry; the issuance inherits the hook's observation when it commits.
#[test]
fn a_hook_during_issuance_is_inherited_by_the_allocation() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = runtime.credential_status().expect("the ledger is open");
        let bundle = runtime.bundle();
        let subject = StatusSubject::from_named_values(
            "person-demographics-v1",
            bundle
                .config
                .selector_profiles
                .get("person-demographics-v1")
                .expect("the lookup"),
            &BTreeMap::from([
                (
                    "given_name".to_owned(),
                    SelectorValue::String(GIVEN_NAME.to_owned()),
                ),
                (
                    "family_name".to_owned(),
                    SelectorValue::String(FAMILY_NAME.to_owned()),
                ),
                (
                    "birth_date".to_owned(),
                    SelectorValue::String(BIRTH_DATE.to_owned()),
                ),
            ]),
        )
        .expect("the subject keys");
        let now = Utc::now();
        let mut issuance = status
            .ledger()
            .begin(status.issuance(), status.signing_deadline())
            .await
            .expect("an issuance begins");
        let references = issuance
            .allocate(
                &AllocationFields {
                    requirement_id: REQUIREMENT,
                    subject: &subject,
                    issued_at: now,
                    not_after: now + chrono::TimeDelta::minutes(5),
                    source_read: SourceRead::Http { request_time: now },
                },
                CredentialMembers::Unbound { count: 1 },
            )
            .await
            .expect("an entry is allocated");

        let hook = Hook::record(2, "patched", canary_values(json!("paused")));
        assert_no_content(&deliver(&http, &hook).await);

        assert_eq!(
            issuance.commit().await.expect("the issuance commits"),
            EntryStatus::Suspended
        );
        assert_eq!(
            status
                .ledger()
                .entry_status(status.reserved(), references[0].entry())
                .await
                .unwrap(),
            EntryStatus::Suspended
        );
    });
}

/// A wrong signature, a stale timestamp, a Proposal subject, a subject of
/// any other kind, another publisher and another record type each change
/// nothing; the first four are refused.
#[test]
fn unauthenticated_or_unrecognised_deliveries_change_nothing() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let suspend = || Hook::record(3, "patched", canary_values(json!("paused")));

        let wrong_key = deliver_signed(&http, &suspend(), OTHER_KEY, Utc::now().timestamp()).await;
        assert_unauthenticated_delivery(&wrong_key);

        let stale =
            deliver_signed(&http, &suspend(), HOOK_KEY, Utc::now().timestamp() - 3600).await;
        assert_unauthenticated_delivery(&stale);

        let mut proposal = suspend();
        proposal.subject = json!({"proposalReference": RECORD_REFERENCE, "proposalRevision": 3});
        let refused = deliver(&http, &proposal).await;
        assert_eq!(refused.status_code(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(refused.header("content-type"), "application/problem+json");

        let mut release = suspend();
        release.subject = json!({"releaseReference": RECORD_REFERENCE, "releaseRevision": 3});
        let refused = deliver(&http, &release).await;
        assert_eq!(refused.status_code(), axum::http::StatusCode::BAD_REQUEST);

        // Signed with the hook source's key, but naming another publisher.
        let mut other_publisher = suspend();
        other_publisher.source = "https://other.example.org".to_owned();
        let refused = deliver(&http, &other_publisher).await;
        assert_unauthenticated_delivery(&refused);

        let mut other_type = suspend();
        other_type.data["recordType"] = json!("vehicle");
        assert_no_content(&deliver(&http, &other_type).await);
        assert_eq!(ignored(&runtime, IgnoredChange::RecordType), 1);

        for response in [&wrong_key, &stale] {
            let text = response.text();
            assert!(
                !text.contains(GIVEN_NAME) && !text.contains(RECORD_CANARY),
                "{text}"
            );
        }
        assert_eq!(entry_status(&runtime, &status).await, EntryStatus::Valid);
    });
    assert!(transition_rows_blocking(&database_url).is_empty());
}

/// A tombstone suspends, never revokes, even when the record's last status
/// value maps to revoked.
#[test]
fn a_tombstone_suspends_and_never_revokes() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let tombstone = Hook::record(6, "tombstoned", canary_values(json!("withdrawn")));
        assert_no_content(&deliver(&http, &tombstone).await);
        assert_eq!(
            entry_status(&runtime, &status).await,
            EntryStatus::Suspended
        );
    });
}

/// A mapped revoked value revokes. A later value mapped to valid reinstates
/// neither a revoked nor a suspended credential: only an operator does.
#[test]
fn a_mapped_revoked_revokes_and_no_hook_reinstates() {
    let database_url = status_database_url();
    let url = database_url.clone();
    with_deployment(&database_url, move |prepared, runtime, http| async move {
        let revoked = issue_one(&http).await;
        let withdrawn = Hook::record(7, "patched", canary_values(json!("withdrawn")));
        assert_no_content(&deliver(&http, &withdrawn).await);
        assert_eq!(entry_status(&runtime, &revoked).await, EntryStatus::Invalid);
        let active = Hook::record(8, "patched", canary_values(json!("active")));
        assert_no_content(&deliver(&http, &active).await);
        assert_eq!(entry_status(&runtime, &revoked).await, EntryStatus::Invalid);

        let suspended = issue_one(&http).await;
        assert_eq!(entry_status(&runtime, &suspended).await, EntryStatus::Valid);
        let paused = Hook::record(9, "patched", canary_values(json!("paused")));
        assert_no_content(&deliver(&http, &paused).await);
        assert_eq!(
            entry_status(&runtime, &suspended).await,
            EntryStatus::Suspended
        );
        let audited = status_audit_records(&prepared.audit_path).len();
        let rows = transition_rows(&url).await.len();
        let active = Hook::record(10, "patched", canary_values(json!("active")));
        assert_no_content(&deliver(&http, &active).await);
        assert_eq!(
            entry_status(&runtime, &suspended).await,
            EntryStatus::Suspended
        );
        // A value mapped to valid attempts no transition at all: nothing is
        // audited and no row is written, not even a refusal.
        assert_eq!(status_audit_records(&prepared.audit_path).len(), audited);
        assert_eq!(transition_rows(&url).await.len(), rows);
    });
}

/// An unknown status value, a missing or null status, and a missing or null
/// selector field change nothing, are counted, and are acknowledged so the
/// publisher does not retry.
#[test]
fn unmapped_missing_or_null_values_change_nothing_and_are_counted() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let mut revision = 10;
        let mut next = |values: Value| {
            revision += 1;
            Hook::record(revision, "patched", values)
        };
        let unknown = next(canary_values(json!("archived")));
        let not_text = next(canary_values(json!(3)));
        let null_status = next(canary_values(Value::Null));
        let mut missing_status_values = canary_values(Value::Null);
        missing_status_values
            .as_object_mut()
            .unwrap()
            .remove("status");
        let missing_status = next(missing_status_values);
        let mut null_selector_values = canary_values(json!("withdrawn"));
        null_selector_values["birthDate"] = Value::Null;
        let null_selector = next(null_selector_values);
        let mut missing_selector_values = canary_values(json!("withdrawn"));
        missing_selector_values
            .as_object_mut()
            .unwrap()
            .remove("givenName");
        let missing_selector = next(missing_selector_values);
        let mut invalid_selector_values = canary_values(json!("withdrawn"));
        invalid_selector_values["birthDate"] = json!("13/07/1990");
        let invalid_selector = next(invalid_selector_values);
        for hook in [
            &unknown,
            &not_text,
            &null_status,
            &missing_status,
            &null_selector,
            &missing_selector,
            &invalid_selector,
        ] {
            assert_no_content(&deliver(&http, hook).await);
        }
        assert_eq!(ignored(&runtime, IgnoredChange::StatusUnmapped), 2);
        assert_eq!(ignored(&runtime, IgnoredChange::StatusMissing), 2);
        assert_eq!(ignored(&runtime, IgnoredChange::SelectorMissing), 2);
        assert_eq!(ignored(&runtime, IgnoredChange::SelectorInvalid), 1);
        assert_eq!(entry_status(&runtime, &status).await, EntryStatus::Valid);
    });
    assert!(transition_rows_blocking(&database_url).is_empty());
}

/// A hook revocation and an operator revocation read differently in the
/// ledger: cause, event id, source revision, publisher and package
/// revision for the hook; principals and case reference for the operator.
/// The intake audits its transitions under `cause: hook`.
#[test]
fn hook_and_operator_revocations_read_differently() {
    let database_url = status_database_url();
    let audit_slot = Arc::new(Mutex::new(Vec::new()));
    let slot = Arc::clone(&audit_slot);
    let event_slot = Arc::new(Mutex::new(String::new()));
    let event = Arc::clone(&event_slot);
    with_deployment(&database_url, move |prepared, runtime, http| async move {
        let by_operator = issue_one(&http).await;
        let by_hook = issue_one(&http).await;
        let (operator_entry, _) = entry_of(&by_operator);
        transition(&runtime, &operator_entry, EntryStatus::Invalid).await;
        let withdrawn = Hook::record(12, "patched", canary_values(json!("withdrawn")));
        assert_no_content(&deliver(&http, &withdrawn).await);
        *event.lock().unwrap() = withdrawn.id.clone();
        assert_eq!(entry_status(&runtime, &by_hook).await, EntryStatus::Invalid);
        assert_eq!(
            entry_status(&runtime, &by_operator).await,
            EntryStatus::Invalid
        );
        *slot.lock().unwrap() = status_audit_records(&prepared.audit_path);
    });
    let rows = transition_rows_blocking(&database_url);
    assert_eq!(rows.len(), 2, "{rows:?}");
    let hook = rows
        .iter()
        .find(|row| row["cause"] == "hook")
        .expect("a hook transition");
    assert_eq!(hook["to_status"], 1);
    assert_eq!(hook["event_id"], json!(event_slot.lock().unwrap().clone()));
    assert_eq!(hook["source_revision"], 12);
    assert_eq!(hook["event_source"], PUBLISHER);
    assert_eq!(hook["package_revision"], PACKAGE_REVISION);
    assert_eq!(hook["mapping_version"], 1);
    assert!(hook["operator_principals"].is_null());
    assert!(hook["case_reference"].is_null());
    let operator = rows
        .iter()
        .find(|row| row["cause"] == "operator")
        .expect("an operator transition");
    assert_eq!(operator["to_status"], 1);
    assert!(operator["event_id"].is_null());
    assert!(operator["source_revision"].is_null());
    assert!(operator["event_source"].is_null());
    assert!(operator["mapping_version"].is_null());
    assert_eq!(operator["operator_principals"], json!(["operator-a"]));
    assert_eq!(operator["case_reference"], "case-a");
    // A revoked entry is final, so the hook applied to the other one only.
    let records = audit_slot.lock().unwrap().clone();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["cause"], "hook");
    assert_eq!(records[0]["outcome"], "applied");
    assert_eq!(records[0]["to"], "revoked");
    assert!(records[0].get("operator").is_none());
}

/// Redelivering one event changes nothing more: one transition row.
#[test]
fn a_redelivered_event_applies_once() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let hook = Hook::record(3, "patched", canary_values(json!("paused")));
        assert_no_content(&deliver(&http, &hook).await);
        assert_no_content(&deliver(&http, &hook).await);
        assert_eq!(
            entry_status(&runtime, &status).await,
            EntryStatus::Suspended
        );
    });
    assert_eq!(transition_rows_blocking(&database_url).len(), 1);
}

/// With the ledger down the intake answers 503, so the publisher retries;
/// the retry, once the ledger is back, applies the change.
#[test]
fn an_unavailable_ledger_answers_503_and_the_retry_applies() {
    let database_url = status_database_url();
    let url = database_url.clone();
    with_deployment(&database_url, move |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let administrator = administrator(&url).await;
        administrator
            .batch_execute("ALTER SCHEMA evidence_status RENAME TO evidence_status_gone")
            .await
            .expect("the ledger schema is renamed");
        let hook = Hook::record(3, "patched", canary_values(json!("paused")));
        let response = deliver(&http, &hook).await;
        assert_eq!(
            response.status_code(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        administrator
            .batch_execute("ALTER SCHEMA evidence_status_gone RENAME TO evidence_status")
            .await
            .expect("the ledger schema is restored");
        assert_no_content(&deliver(&http, &hook).await);
        assert_eq!(
            entry_status(&runtime, &status).await,
            EntryStatus::Suspended
        );
    });
}

/// A process whose mapping version another process has superseded applies
/// no hook and answers 503.
#[test]
fn a_superseded_mapping_version_applies_no_hook() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let ledger = runtime.credential_status().expect("the ledger is open");
        ledger
            .ledger()
            .register_mapping_version(ledger.reserved(), MappingVersion::new(2).unwrap(), &[])
            .await
            .expect("a newer mapping registers");
        let hook = Hook::record(3, "patched", canary_values(json!("withdrawn")));
        let response = deliver(&http, &hook).await;
        assert_eq!(
            response.status_code(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(entry_status(&runtime, &status).await, EntryStatus::Valid);
    });
}

/// The deployment's runtime file as another process with its own audit
/// journal is given it: with `ring` as its pseudonym key ring.
fn write_process_runtime(prepared: &PreparedAcceptance, original: &str, ring: &str, audit: &str) {
    let earlier = "      version: 1\n      keyRef: secret:file/status-pseudonym-key\n";
    let journal = prepared.audit_path.to_str().expect("the path is UTF-8");
    for expected in [earlier, journal] {
        assert_eq!(original.matches(expected).count(), 1, "{expected}");
    }
    make_file_writable(&prepared.runtime_path);
    fs::write(
        &prepared.runtime_path,
        original
            .replace(earlier, ring)
            .replace(journal, &format!("{journal}.{audit}")),
    )
    .expect("runtime file is written");
    make_file_read_only(&prepared.runtime_path);
}

/// After a rotation, a process still running on the earlier key answers 503
/// to a source change, issues no credential, and leaves the change to the
/// publisher's retry, which reaches the credential through a process on the
/// promoted key. The earlier runtime file no longer starts.
#[test]
fn a_process_on_a_superseded_pseudonym_key_accepts_no_hook_and_does_not_start() {
    let database_url = status_database_url();
    with_deployment(&database_url, |prepared, _, http| async move {
        let status = issue_one(&http).await;
        let original = fs::read_to_string(&prepared.runtime_path).expect("runtime file reads");
        write_secret(
            &prepared.temporary.path().join("secrets"),
            "status-pseudonym-key-2",
            "status-pseudonym-key-2-32-bytes-minimum-value",
        );
        let earlier_ring = "      version: 1\n      keyRef: secret:file/status-pseudonym-key\n";
        let promoted_ring =
            "      version: 2\n      keyRef: secret:file/status-pseudonym-key-2\n    \
                             retained:\n      - version: 1\n        \
                             keyRef: secret:file/status-pseudonym-key\n";
        write_process_runtime(&prepared, &original, promoted_ring, "promoted");
        let start = || {
            EvidenceRuntime::initialize_with_authenticator(
                &prepared.runtime_path,
                authenticator_with_client_admission(None, None),
            )
        };
        let promoted = Arc::new(start().await.expect("the promoted key starts"));
        let promoted_http = TestServer::new(build_app(Arc::clone(&promoted)));
        let active = Hook::record(2, "patched", canary_values(json!("active")));
        assert_no_content(&deliver(&promoted_http, &active).await);

        let withdrawn = Hook::record(3, "patched", canary_values(json!("withdrawn")));
        assert_eq!(
            deliver(&http, &withdrawn).await.status_code(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        let refused = issue(&http, EVIDENCE_SD_JWT_VC_MEDIA_TYPE, batch_holder_keys(1)).await;
        assert_eq!(
            refused.status_code(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(entry_status(&promoted, &status).await, EntryStatus::Valid);
        assert_no_content(&deliver(&promoted_http, &withdrawn).await);
        assert_eq!(entry_status(&promoted, &status).await, EntryStatus::Invalid);

        write_process_runtime(&prepared, &original, earlier_ring, "rolled-back");
        let Err(error) = start().await else {
            panic!("the earlier runtime file started");
        };
        let RuntimeInitializationError::CredentialStatus(fault) = error else {
            panic!("another refusal: {error:?}");
        };
        assert_eq!(
            fault.to_string(),
            "credentialStatus key material is refused at \
             /credentialStatus/pseudonymKeys/current/version: the status ledger was already \
             used with a pseudonym key of a higher version"
        );
    });
}

/// A purge keeps the observation a live entry still needs. Its revision is
/// what shows a redelivered older hook to be old, because reinstating an
/// entry records no source revision on it.
#[test]
fn an_older_hook_redelivered_after_a_purge_suspends_no_reinstated_credential() {
    let database_url = status_database_url();
    with_deployment(&database_url, |_, runtime, http| async move {
        let status = issue_one(&http).await;
        let mut paused = Hook::record(5, "patched", canary_values(json!("paused")));
        paused.time = hook_time(-3);
        assert_no_content(&deliver(&http, &paused).await);
        assert_eq!(
            entry_status(&runtime, &status).await,
            EntryStatus::Suspended
        );
        let mut active = Hook::record(6, "patched", canary_values(json!("active")));
        active.time = hook_time(-2);
        assert_no_content(&deliver(&http, &active).await);
        transition(&runtime, &entry_of(&status).0, EntryStatus::Valid).await;

        let ledger = runtime.credential_status().expect("the ledger is open");
        let purged = ledger
            .ledger()
            .purge_observations(
                ledger.reserved(),
                Duration::from_millis(1),
                PURGE_BATCH_ROWS,
            )
            .await
            .expect("the observations purge");

        assert_no_content(&deliver(&http, &paused).await);
        assert_eq!(entry_status(&runtime, &status).await, EntryStatus::Valid);
        assert_eq!(purged, 0, "the live entry keeps its observation");
        assert_eq!(ignored(&runtime, IgnoredChange::Stale), 1);
    });
}

/// The retention task runs a pass when it starts, which deletes the expired
/// rows of both tables, and it ends with the server's shutdown.
#[test]
fn the_retention_task_purges_at_start_and_stops_on_shutdown() {
    let database_url = status_database_url();
    let url = database_url.clone();
    let logs = with_deployment(&database_url, move |_, runtime, http| async move {
        // A subject with no credential: only its observation is recorded.
        let hook = Hook::record(5, "patched", canary_values(json!("paused")));
        assert_no_content(&deliver(&http, &hook).await);
        let client = administrator(&url).await;
        client
            .batch_execute(
                "UPDATE evidence_status.observations \
                 SET captured_at = captured_at - interval '31 days'; \
                 INSERT INTO evidence_status.operator_requests \
                 (key_reference, request_reference, answer, created_at) \
                 VALUES ('key', 'request', '{}', statement_timestamp() - interval '25 hours')",
            )
            .await
            .expect("one expired row in each table");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn({
            let runtime = Arc::clone(&runtime);
            async move {
                runtime
                    .run_status_retention(async {
                        let _ = stopped.await;
                    })
                    .await;
            }
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let held: i64 = client
                .query_one(
                    "SELECT (SELECT count(*) FROM evidence_status.observations) \
                     + (SELECT count(*) FROM evidence_status.operator_requests)",
                    &[],
                )
                .await
                .expect("the tables count")
                .get(0);
            if held == 0 {
                break;
            }
            assert!(Instant::now() < deadline, "{held} expired rows stay");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the task ends with the shutdown")
            .unwrap();
    });
    let logs = serde_json::to_string(&logs).expect("the logs serialize");
    assert_no_canary("the logs", &logs, &[]);
}

/// A pass whose observation purge fails still expires the operator request
/// claims, and logs the failed purge.
#[test]
fn a_failed_observation_purge_does_not_keep_the_claims() {
    let database_url = status_database_url();
    let url = database_url.clone();
    let logs = with_deployment(&database_url, move |_, runtime, _| async move {
        let client = administrator(&url).await;
        client
            .batch_execute(
                "ALTER TABLE evidence_status.observations RENAME TO observations_unreachable; \
                 INSERT INTO evidence_status.operator_requests \
                 (key_reference, request_reference, answer, created_at) \
                 VALUES ('key', 'request', '{}', statement_timestamp() - interval '25 hours')",
            )
            .await
            .expect("the observation purge cannot reach its table");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn({
            let runtime = Arc::clone(&runtime);
            async move {
                runtime
                    .run_status_retention(async {
                        let _ = stopped.await;
                    })
                    .await;
            }
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let held: i64 = client
                .query_one(
                    "SELECT count(*) FROM evidence_status.operator_requests",
                    &[],
                )
                .await
                .expect("the claims count")
                .get(0);
            if held == 0 {
                break;
            }
            assert!(Instant::now() < deadline, "the expired claim stays");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the task ends with the shutdown")
            .unwrap();
    });
    let failures: Vec<&Value> = logs
        .iter()
        .filter(|line| {
            line["fields"]["message"]
                == "a credential status retention purge failed; it runs again in an hour"
        })
        .collect();
    assert_eq!(failures.len(), 1, "{logs:?}");
    assert_eq!(failures[0]["fields"]["rows"], "observations");
}

#[path = "status_operator_route_tests.rs"]
mod status_operator_routes;
