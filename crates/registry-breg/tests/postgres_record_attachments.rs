// SPDX-License-Identifier: Apache-2.0
//! Record attachment slots: an immediate Action create writes one file with
//! its record, a granted profile reads it inside its row boundary, and
//! retention removes references before it removes bytes.
#![cfg(feature = "postgres-test")]
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine as _;
use registry_breg::api::{VerifiedClaimValue, VerifiedRequestClaims};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::field_encryption_backfill::{
    erase_field_encryption_history, FieldEncryptionHistoryErasureRequest,
};
use registry_breg::history_erasure::{
    erase_record_history, HistoryErasureError, HistoryErasureOutcome, HistoryErasureRequest,
    HistoryErasureTimeouts, RecordHistoryErasureTarget,
};
use registry_breg::mutation::{MutationError, MutationFaultPoint};
use registry_breg::postgres::RegistryLockKey;
use registry_breg_client::{
    BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey, BRegProposalState, BRegRecordFormat,
};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use sha2::Digest as _;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tower::util::ServiceExt as _;
use uuid::Uuid;

const EVIDENCE: &[u8] = b"synthetic-evidence";
const FILE_CANARY: &[u8] = b"record-file-canary";

fn claims(subject: &str, jurisdiction: &str, scope: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        subject,
        BTreeSet::from([scope.to_owned()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string(jurisdiction).unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap()
}
fn clerk(jurisdiction: &str) -> VerifiedRequestClaims {
    claims("clerk", jurisdiction, "application:manage")
}
fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}
fn repr_digest(bytes: &[u8]) -> String {
    format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(bytes))
    )
}

fn jurisdiction_boundary() -> Value {
    json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}])
}

fn record_source() -> Value {
    json!({"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject",
        "project":{"id":"record-attachment-test","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://record-attachment.example.test"},
        "datasets":{"directory":{}},
        "recordTypes":{
            "programme":{"primaryDataset":"directory","route":"programmes","mutationMode":"mutable",
                "fields":[{"id":"open","type":"boolean","required":true,"classification":"internal"},
                    {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}]},
            "application":{"primaryDataset":"directory","route":"applications","mutationMode":"mutable",
                "fields":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"programme","type":"reference","target":"programme","required":true,"classification":"internal"}],
                "attachments":[{"id":"evidence","maximumBytes":64,"contentTypes":["text/plain","application/pdf"],
                    "classification":"restricted","writeOnce":true}],
                "hooks":[{"phase":"after","id":"application-created","trigger":"created","projection":["name"]}]}},
        "actions":{
            "register":{"execution":{"mode":"immediate"},
                "inputs":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"programme","type":"reference","target":"programme","required":true,"classification":"internal"}],
                "commitGuards":{"targets":[{"input":"programme","when":{"field":"open","equals":true}}]},
                "plan":{"type":"fixed","effects":[{"id":"application","target":{"recordType":"application"},
                    "operation":"create","set":{"name":{"fromInput":"name"},"jurisdiction":{"fromInput":"jurisdiction"},
                        "programme":{"fromInput":"programme"}},
                    "attachments":{"evidence":{"fromAttachment":"evidence"}}}]}},
            "rename":{"execution":{"mode":"proposal","proposal":{"review":{"type":"none"},
                    "application":{"mode":"manual"},"retention":{"mode":"operator-erase"},
                    "attachments":[{"id":"support","required":false,"maximumBytes":4096,
                        "contentTypes":["text/plain"],"classification":"restricted"}]}},
                "inputs":[{"id":"target","type":"reference","target":"application","required":true,"classification":"internal"},
                    {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"}],
                "commitGuards":{"targets":[{"input":"target","revision":"unchanged"}]},
                "plan":{"type":"fixed","effects":[{"id":"name","target":{"fromInput":"target"},"operation":"patch",
                    "set":{"name":{"fromInput":"value"}}}]}},
            // The built-in executor applies `enrol`, so its promotion runs on
            // the automatic path. `note` is a Proposal file nothing promotes.
            "enrol":{"execution":{"mode":"proposal","proposal":{"review":{"type":"none"},
                    "application":{"mode":"automatic","maximumAttempts":3},"retention":{"mode":"operator-erase"},
                    "attachments":[{"id":"document","required":false,"maximumBytes":64,
                            "contentTypes":["text/plain"],"classification":"restricted"},
                        {"id":"note","required":false,"maximumBytes":64,
                            "contentTypes":["text/plain"],"classification":"restricted"}]}},
                "inputs":[{"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"programme","type":"reference","target":"programme","required":true,"classification":"internal"}],
                "plan":{"type":"fixed","effects":[{"id":"application","target":{"recordType":"application"},
                    "operation":"create","set":{"name":{"fromInput":"name"},"jurisdiction":{"fromInput":"jurisdiction"},
                        "programme":{"fromInput":"programme"}},
                    "attachments":{"evidence":{"fromAttachment":"document"}}}]}},
            // A caller applies `amend`. One file fills the slot of the record
            // it creates and the slot of the record it updates.
            "amend":{"execution":{"mode":"proposal","proposal":{"review":{"type":"none"},
                    "application":{"mode":"manual"},"retention":{"mode":"operator-erase"},
                    "attachments":[{"id":"document","required":true,"maximumBytes":64,
                        "contentTypes":["text/plain"],"classification":"restricted"}]}},
                "inputs":[{"id":"target","type":"reference","target":"application","required":true,"classification":"internal"},
                    {"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                    {"id":"programme","type":"reference","target":"programme","required":true,"classification":"internal"}],
                "commitGuards":{"targets":[{"input":"target","revision":"unchanged"}]},
                "plan":{"type":"fixed","effects":[
                    {"id":"copy","target":{"recordType":"application"},"operation":"create",
                        "set":{"name":{"fromInput":"name"},"jurisdiction":{"fromInput":"jurisdiction"},
                            "programme":{"fromInput":"programme"}},
                        "attachments":{"evidence":{"fromAttachment":"document"}}},
                    {"id":"original","target":{"fromInput":"target"},"operation":"patch",
                        "set":{"name":{"fromInput":"name"}},
                        "attachments":{"evidence":{"fromAttachment":"document"}}}]}}},
        "accessProfiles":{
            "clerk":{"default":true,"principalClaim":"sub","requiredScopes":["application:manage"],
                "requiredPurposes":["registry-administration"],"permissions":{
                    "records":[{"recordType":"application","operations":["get","list"],
                            "readableFields":["name","jurisdiction","programme"],"readableAttachments":["evidence"],
                            "rowBoundaries":jurisdiction_boundary()},
                        {"recordType":"programme","operations":["get","list"],"readableFields":["open","jurisdiction"],
                            "rowBoundaries":jurisdiction_boundary()}],
                    "actions":[{"action":"register","operations":["invoke"],"results":["application"],"targets":[
                            {"recordType":"programme","rowBoundaries":jurisdiction_boundary()},
                            {"recordType":"application","rowBoundaries":jurisdiction_boundary()}]},
                        {"action":"rename","operations":["start"],"targets":[
                            {"recordType":"application","rowBoundaries":jurisdiction_boundary()}]},
                        {"action":"enrol","operations":["start"],"targets":[
                            {"recordType":"programme","rowBoundaries":jurisdiction_boundary()},
                            {"recordType":"application","rowBoundaries":jurisdiction_boundary()}]},
                        {"action":"amend","operations":["start"],"targets":[
                            {"recordType":"programme","rowBoundaries":jurisdiction_boundary()},
                            {"recordType":"application","rowBoundaries":jurisdiction_boundary()}]}],
                    "proposals":[{"action":"rename","operations":["get","list","edit","submit","apply"],
                        "party":"owner","readableInputs":["target","value"],"readableAttachments":["support"],"writableAttachments":["support"],
                        "targets":[{"recordType":"application","rowBoundaries":jurisdiction_boundary()}]},
                        {"action":"enrol","operations":["get","list","edit","submit"],
                            "party":"owner","readableInputs":["name","jurisdiction","programme"],"readableAttachments":["document","note"],
                            "writableAttachments":["document","note"],"targets":[
                                {"recordType":"programme","rowBoundaries":jurisdiction_boundary()},
                                {"recordType":"application","rowBoundaries":jurisdiction_boundary()}]},
                        {"action":"amend","operations":["get","list","edit","submit","apply"],
                            "party":"owner","readableInputs":["target","name","jurisdiction","programme"],"readableAttachments":["document"],
                            "writableAttachments":["document"],"targets":[
                                {"recordType":"programme","rowBoundaries":jurisdiction_boundary()},
                                {"recordType":"application","rowBoundaries":jurisdiction_boundary()}]}]}},
            "auditor":{"principalClaim":"sub","requiredScopes":["application:audit"],
                "requiredPurposes":["registry-administration"],"permissions":{
                    "records":[{"recordType":"application","operations":["get"],"readableFields":["name"],
                        "readableAttachments":["evidence"],"rowBoundaries":"unrestricted"}]}},
            "viewer":{"principalClaim":"sub","requiredScopes":["application:view"],
                "requiredPurposes":["registry-administration"],"permissions":{
                    "records":[{"recordType":"application","operations":["get"],"readableFields":["name"],
                        "rowBoundaries":"unrestricted"}]}}}})
}

fn compile(source: Value) -> Result<registry_breg::CompiledRegistry, String> {
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap())
        .map_err(|error| format!("{error:?}"))?;
    compile_project(&project, &[], CompileProfile::Authoring).map_err(|error| format!("{error:?}"))
}
fn registry() -> registry_breg::CompiledRegistry {
    compile(record_source()).expect("record attachment fixture compiles")
}

struct Exchange {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}
impl Exchange {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_owned()
    }
}

async fn send(
    fixture: &client_http::ClientFixture,
    claims: VerifiedRequestClaims,
    mut request: Request<Body>,
) -> Exchange {
    request.extensions_mut().insert(claims);
    let response = registry_breg::api::router(fixture.service())
        .oneshot(request)
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    Exchange {
        status,
        headers,
        body,
    }
}

fn file(content_type: &str, bytes: &[u8]) -> Value {
    json!({"contentType":content_type,"sha256":sha256_hex(bytes),
        "content":base64::engine::general_purpose::STANDARD.encode(bytes)})
}

async fn invoke(
    fixture: &client_http::ClientFixture,
    claims: VerifiedRequestClaims,
    idempotency_key: &str,
    input: Value,
    attachments: Option<Value>,
) -> Exchange {
    let mut body = json!({"input":input});
    if let Some(attachments) = attachments {
        body["attachments"] = attachments;
    }
    send(
        fixture,
        claims,
        Request::builder()
            .method("POST")
            .uri("/v1/actions/register")
            .header("content-type", "application/json")
            .header("idempotency-key", idempotency_key)
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap(),
    )
    .await
}

fn register_input(programme: Uuid) -> Value {
    json!({"name":"Synthetic applicant","jurisdiction":"zone-a","programme":programme.to_string()})
}

async fn register(
    fixture: &client_http::ClientFixture,
    programme: Uuid,
    idempotency_key: &str,
    bytes: &[u8],
) -> Uuid {
    let response = invoke(
        fixture,
        clerk("zone-a"),
        idempotency_key,
        register_input(programme),
        Some(json!({"evidence":file("text/plain", bytes)})),
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let id = response.json()["results"]["application"]["recordId"]
        .as_str()
        .expect("the granted result names the created record")
        .to_owned();
    Uuid::parse_str(&id).unwrap()
}

async fn download(
    fixture: &client_http::ClientFixture,
    claims: VerifiedRequestClaims,
    record: &str,
    slot: &str,
    profile: Option<&str>,
) -> Exchange {
    let query = profile.map_or_else(String::new, |profile| format!("?accessProfile={profile}"));
    send(
        fixture,
        claims,
        Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/records/applications/{record}/attachments/{slot}{query}"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn insert_programme(
    fixture: &client_http::ClientFixture,
    open: bool,
    jurisdiction: &str,
) -> Uuid {
    let programme = &fixture.registry.entities()["programme"];
    let id = Uuid::new_v4();
    fixture
        .database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{}\" (record_id, record_revision, record_lifecycle,
                    active_package_revision, \"{}\", \"{}\") VALUES ($1, 1, 'active', $2, $3, $4)",
                programme.physical_table,
                programme.fields["open"].physical_name,
                programme.fields["jurisdiction"].physical_name
            ),
            &[&id, &fixture.identity.activation_id, &open, &jurisdiction],
        )
        .await
        .unwrap();
    id
}

#[derive(Debug, Eq, PartialEq)]
struct Counts {
    applications: i64,
    references: i64,
    live_references: i64,
    blobs: i64,
    outbox: i64,
}

async fn counts(fixture: &client_http::ClientFixture) -> Counts {
    let application = &fixture.registry.entities()["application"];
    let row = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT (SELECT count(*) FROM registry_data.\"{}\"),
                    (SELECT count(*) FROM registry_internal.registry_record_attachments),
                    (SELECT count(*) FROM registry_internal.registry_record_attachments
                      WHERE erased_at IS NULL),
                    (SELECT count(*) FROM registry_internal.registry_attachment_blobs),
                    (SELECT count(*) FROM registry_internal.registry_outbox)",
                application.physical_table
            ),
            &[],
        )
        .await
        .unwrap();
    Counts {
        applications: row.get(0),
        references: row.get(1),
        live_references: row.get(2),
        blobs: row.get(3),
        outbox: row.get(4),
    }
}

async fn erase_history(
    fixture: &client_http::ClientFixture,
    record: Uuid,
) -> HistoryErasureOutcome {
    erase_history_through(fixture, record, 1).await
}

async fn erase_history_through(
    fixture: &client_http::ClientFixture,
    record: Uuid,
    revision: i64,
) -> HistoryErasureOutcome {
    try_erase_history(fixture, record, revision, &[])
        .await
        .expect("history erasure succeeds")
}

async fn erase_history_and_files(
    fixture: &client_http::ClientFixture,
    record: Uuid,
) -> HistoryErasureOutcome {
    try_erase_history(fixture, record, 1, &["evidence".to_owned()])
        .await
        .expect("named file erasure succeeds")
}

async fn try_erase_history(
    fixture: &client_http::ClientFixture,
    record: Uuid,
    revision: i64,
    slots: &[String],
) -> Result<HistoryErasureOutcome, HistoryErasureError> {
    let target = RecordHistoryErasureTarget::new("application", record, revision)
        .with_erase_files(&fixture.registry, slots)?;
    let (mut migration, task) = fixture.database.connect_migration().await;
    let result = erase_record_history(
        &mut migration,
        HistoryErasureRequest {
            expected: &fixture.identity,
            migration_role: &fixture.database.migration_role,
            lock_key: RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
            timeouts: HistoryErasureTimeouts::new(Duration::from_secs(5), Duration::from_secs(5))
                .unwrap(),
            audit: &fixture
                .database
                .audit(AuditProfile::production_from_secret_bytes(vec![0x71; 32].into()).unwrap()),
            operator_reference: "operator-reference",
            reason: "retention-request",
            target,
        },
    )
    .await;
    drop(migration);
    task.abort();
    result
}

fn assert_erasure_audit(fixture: &client_http::ClientFixture, outcome: &HistoryErasureOutcome) {
    let entries = fixture.database.audit_entries();
    let terminal = entries
        .iter()
        .rev()
        .find(|entry| {
            entry["schema"] == registry_breg::history_erasure::HISTORY_ERASURE_AUDIT_SCHEMA
                && entry["record"]["outcome"] == "committed"
        })
        .expect("the erasure has a committed audit entry");
    assert_eq!(
        terminal["record"]["erasedFileReferenceCount"],
        outcome.erased_file_reference_count
    );
    assert_eq!(
        terminal["record"]["keptFileReferenceCount"],
        outcome.kept_file_reference_count
    );
    assert_eq!(
        terminal["record"]["removedProposalLinkCount"],
        outcome.removed_proposal_link_count
    );
}

fn assert_file(response: &Exchange, bytes: &[u8]) {
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, bytes);
    assert_eq!(response.headers["content-type"], "text/plain");
    assert_eq!(response.headers["repr-digest"], repr_digest(bytes).as_str());
    assert_eq!(response.headers["x-content-type-options"], "nosniff");
    assert_eq!(response.headers["cache-control"], "no-store");
    assert!(response.headers["content-disposition"]
        .to_str()
        .unwrap()
        .starts_with("attachment"));
}

fn enrol_input(programme: Uuid, name: &str) -> Value {
    json!({"name":name,"jurisdiction":"zone-a","programme":programme.to_string()})
}

fn amend_input(target: Uuid, programme: Uuid, name: &str) -> Value {
    json!({"target":target.to_string(),"name":name,"jurisdiction":"zone-a",
        "programme":programme.to_string()})
}

/// Starts a Proposal of `action_id`, uploads each `(slot, bytes)` file as
/// text and submits it.
async fn submit_proposal(
    fixture: &client_http::ClientFixture,
    action_id: &str,
    input: Value,
    files: &[(&str, &[u8])],
    prefix: &str,
) -> registry_breg_client::BRegProposal {
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let action = metadata.value.select_action(action_id, "clerk").unwrap();
    let request = registry_breg_client::BRegActionInvocationRequest::new(
        &action,
        input.as_object().unwrap().clone(),
        None,
    )
    .unwrap();
    let mut proposal = client
        .start_proposal(&action, &request, &key(&format!("{prefix}-start")))
        .await
        .unwrap()
        .value;
    for (slot, bytes) in files {
        proposal = client
            .upload_proposal_attachment(
                &proposal,
                slot,
                "text/plain",
                bytes,
                &key(&format!("{prefix}-upload-{slot}")),
            )
            .await
            .unwrap()
            .value;
    }
    let submit = client
        .prepare_proposal(
            &proposal,
            "submit",
            json!({}),
            &key(&format!("{prefix}-submit")),
        )
        .unwrap();
    client.execute_proposal(&submit).await.unwrap().value
}

async fn apply_proposal(
    fixture: &client_http::ClientFixture,
    submitted: &registry_breg_client::BRegProposal,
    prefix: &str,
) -> Result<registry_breg_client::BRegProposal, registry_breg_client::BaseRegistryClientError> {
    let client = &fixture.http.client;
    let apply = client
        .prepare_proposal(
            submitted,
            "apply",
            json!({"submissionVersion":1,"effectDigest":submitted.effect_digest().unwrap(),
                "reason":"promotion-reason"}),
            &key(&format!("{prefix}-apply")),
        )
        .unwrap();
    client
        .execute_proposal(&apply)
        .await
        .map(|complete| complete.value)
}

/// Runs the built-in executor once and returns the job's state and last
/// error code.
async fn run_automatic(
    fixture: &client_http::ClientFixture,
    proposal: &registry_breg_client::BRegProposal,
) -> (String, Option<String>) {
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT state,last_error_code FROM registry_internal.registry_proposal_application_jobs
             WHERE proposal_id=$1",
            &[&Uuid::parse_str(proposal.id()).unwrap()],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

async fn revisions(fixture: &client_http::ClientFixture) -> i64 {
    fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_revisions",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

/// Live record references as `(record, slot, sha256, attached revision)`.
async fn record_references(
    fixture: &client_http::ClientFixture,
) -> BTreeSet<(Uuid, String, String, i64)> {
    fixture
        .database
        .admin
        .query(
            "SELECT record_id,slot_id,sha256,attached_revision
               FROM registry_internal.registry_record_attachments WHERE erased_at IS NULL",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3)))
        .collect()
}

async fn blob_hashes(fixture: &client_http::ClientFixture) -> BTreeSet<String> {
    fixture
        .database
        .admin
        .query(
            "SELECT sha256 FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect()
}

async fn application_ids(fixture: &client_http::ClientFixture, name: &str) -> BTreeSet<Uuid> {
    let application = &fixture.registry.entities()["application"];
    fixture
        .database
        .admin
        .query(
            &format!(
                "SELECT record_id FROM registry_data.\"{}\" WHERE \"{}\"=$1",
                application.physical_table, application.fields["name"].physical_name
            ),
            &[&name],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect()
}

async fn erase_proposal(
    fixture: &client_http::ClientFixture,
    action_id: &str,
    proposal: &registry_breg_client::BRegProposal,
) -> u64 {
    let (mut migration, task) = fixture.database.connect_migration().await;
    let erasure = registry_breg::proposal_retention::erase_proposal_detail(
        &mut migration,
        &fixture.registry,
        registry_breg::proposal_retention::ProposalDetailErasureScope {
            action_id,
            proposal_id: Uuid::parse_str(proposal.id()).unwrap(),
            submission_version: 1,
        },
    )
    .await
    .unwrap();
    drop(migration);
    task.abort();
    erasure.attachment_references
}

/// The operation a record slot download audits and logs under.
const DOWNLOAD_OPERATION: &str = "records.application.get:attachment:evidence";

/// The phase, outcome and operation of each audit entry since `before`.
fn audited_since(
    fixture: &client_http::ClientFixture,
    before: usize,
) -> Vec<(String, String, String)> {
    fixture.audit_capture.entries()[before..]
        .iter()
        .map(|entry| {
            let field = |name: &str| {
                entry["record"][name]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            };
            (field("phase"), field("outcome"), field("operationId"))
        })
        .collect()
}

fn audited(phase: &str, outcome: &str) -> (String, String, String) {
    (
        phase.to_owned(),
        outcome.to_owned(),
        DOWNLOAD_OPERATION.to_owned(),
    )
}

async fn access_log_operations(fixture: &client_http::ClientFixture, record: Uuid) -> Vec<String> {
    fixture
        .database
        .admin
        .query(
            "SELECT operation_id FROM registry_internal.registry_subject_access_log
              WHERE entity_id = 'application' AND record_id = $1 ORDER BY accessed_at, event_id",
            &[&record],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_with_attachments_can_check_its_target_before_invocation() {
    let mut source = record_source();
    source["actions"]["register"]["commitGuards"]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"input":"programme","revision":"unchanged"}));
    let fixture =
        client_http::ClientFixture::start(compile(source).unwrap(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let request = |path, body: Value| {
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let availability = send(
        &fixture,
        clerk("zone-a"),
        request(
            "/v1/actions/register/availability",
            json!({"targetInput":"programme","input":register_input(programme)}),
        ),
    )
    .await;
    assert_eq!(
        availability.status,
        StatusCode::OK,
        "{}",
        availability.json()
    );
    assert_eq!(availability.json()["availability"]["available"], true);
    assert_eq!(
        availability.json()["availability"]["notChecked"]["attachments"],
        "dry-run"
    );

    let conditions = send(
        &fixture,
        clerk("zone-a"),
        request(
            "/v1/actions/register/target-conditions",
            json!({"input":{"programme":programme.to_string()}}),
        ),
    )
    .await;
    assert_eq!(conditions.status, StatusCode::OK, "{}", conditions.json());
    assert!(conditions.json()["preconditions"]["programme"]["ifMatch"].is_string());
    assert_eq!(counts(&fixture).await.applications, 0);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_and_file_commit_together_and_every_granted_profile_reads_the_same_bytes() {
    // The subject access log is on, so every released file is logged.
    let mut source = record_source();
    source["recordTypes"]["application"]["accessLog"] = json!({"subjectField":"name"});
    let registry = compile(source).expect("record attachment fixture with an access log compiles");
    let fixture = client_http::ClientFixture::start(registry, clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let before = counts(&fixture).await;
    let record = register(&fixture, programme, "register-first", FILE_CANARY).await;
    let after = counts(&fixture).await;
    assert_eq!(after.applications, before.applications + 1);
    assert_eq!(after.references, 1);
    assert_eq!(after.blobs, 1);
    let stored = fixture
        .database
        .admin
        .query_one(
            "SELECT reference.sha256, reference.content_type, reference.byte_size,
                    reference.attached_revision, blob.state
               FROM registry_internal.registry_record_attachments AS reference
               JOIN registry_internal.registry_attachment_blobs AS blob USING (sha256)
              WHERE reference.entity_id = 'application' AND reference.record_id = $1
                AND reference.slot_id = 'evidence'",
            &[&record],
        )
        .await
        .unwrap();
    assert_eq!(stored.get::<_, String>(0), sha256_hex(FILE_CANARY));
    assert_eq!(stored.get::<_, String>(1), "text/plain");
    assert_eq!(stored.get::<_, i64>(2), FILE_CANARY.len() as i64);
    assert_eq!(stored.get::<_, i64>(3), 1);
    assert_eq!(stored.get::<_, String>(4), "live");

    let replay = invoke(
        &fixture,
        clerk("zone-a"),
        "register-first",
        register_input(programme),
        Some(json!({"evidence":file("text/plain", FILE_CANARY)})),
    )
    .await;
    assert_eq!(replay.status, StatusCode::OK);
    assert_eq!(
        replay.json()["results"]["application"]["recordId"],
        record.to_string()
    );
    assert_eq!(
        counts(&fixture).await.references,
        1,
        "a replay attaches nothing"
    );
    let reused = invoke(
        &fixture,
        clerk("zone-a"),
        "register-first",
        register_input(programme),
        Some(json!({"evidence":file("text/plain", b"other bytes")})),
    )
    .await;
    assert_eq!(
        reused.status,
        StatusCode::CONFLICT,
        "a different file is a different request"
    );

    // A download is audited as an attempt and a Returned terminal under the
    // slot's own operation, and the subject access log records it once.
    let audit_before = fixture.audit_capture.entries().len();
    let logged = access_log_operations(&fixture, record).await;
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        FILE_CANARY,
    );
    assert_eq!(
        audited_since(&fixture, audit_before),
        [audited("attempt", ""), audited("terminal", "returned")]
    );
    assert_eq!(
        access_log_operations(&fixture, record).await,
        [logged.clone(), vec![DOWNLOAD_OPERATION.to_owned()]].concat()
    );
    // The concealed 404 of a record the caller cannot see is audited as a
    // Refused terminal and logs nothing.
    let audit_before = fixture.audit_capture.entries().len();
    let absent = Uuid::new_v4();
    assert_eq!(
        download(
            &fixture,
            clerk("zone-a"),
            &absent.to_string(),
            "evidence",
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        audited_since(&fixture, audit_before),
        [audited("attempt", ""), audited("terminal", "refused")]
    );
    assert!(access_log_operations(&fixture, absent).await.is_empty());

    for _ in 0..2 {
        assert_file(
            &download(
                &fixture,
                clerk("zone-a"),
                &record.to_string(),
                "evidence",
                None,
            )
            .await,
            FILE_CANARY,
        );
    }
    assert_file(
        &download(
            &fixture,
            claims("auditor", "zone-z", "application:audit"),
            &record.to_string(),
            "evidence",
            Some("auditor"),
        )
        .await,
        FILE_CANARY,
    );

    let downloaded = fixture
        .http
        .client
        .download_record_attachment("applications", &record.to_string(), "evidence", None)
        .await
        .unwrap()
        .value;
    assert_eq!(downloaded.as_bytes(), FILE_CANARY);
    assert_eq!(downloaded.media_type(), "text/plain");
    assert_eq!(
        downloaded.representation_digest().unwrap().as_str(),
        repr_digest(FILE_CANARY)
    );

    // Hooks project declared fields only. The outbox never carries the file.
    let payloads = fixture
        .database
        .admin
        .query(
            "SELECT payload::text FROM registry_internal.registry_outbox",
            &[],
        )
        .await
        .unwrap();
    assert!(!payloads.is_empty(), "the created hook wrote an event");
    let encoded = base64::engine::general_purpose::STANDARD.encode(FILE_CANARY);
    for row in payloads {
        let payload: Option<String> = row.get(0);
        let payload = payload.unwrap_or_default();
        assert!(!payload.contains("record-file-canary"));
        assert!(!payload.contains(&encoded));
        assert!(!payload.contains("evidence"));
    }

    // The service never releases stored bytes that no longer match the
    // digest recorded when the file was attached.
    let mut corrupt = FILE_CANARY.to_vec();
    corrupt[0] = b'X';
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_blobs SET content = $1",
            &[&corrupt],
        )
        .await
        .unwrap();
    let audit_before = fixture.audit_capture.entries().len();
    let logged = access_log_operations(&fixture, record).await;
    assert_eq!(
        download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None
        )
        .await
        .status,
        StatusCode::SERVICE_UNAVAILABLE,
        "stored bytes that no longer match their digest are never released"
    );
    // A store failure after the attempt still ends in a Refused terminal,
    // and a file that was not released is not logged.
    assert_eq!(
        audited_since(&fixture, audit_before),
        [audited("attempt", ""), audited("terminal", "refused")]
    );
    assert_eq!(access_log_operations(&fixture, record).await, logged);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn profiles_without_the_grant_or_outside_the_row_boundary_cannot_read() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "register-boundary", EVIDENCE).await;
    let record = record.to_string();
    let viewer = || claims("viewer", "zone-a", "application:view");
    let viewed = send(
        &fixture,
        viewer(),
        Request::builder()
            .uri(format!(
                "/v1/records/applications/{record}?accessProfile=viewer"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        viewed.status,
        StatusCode::OK,
        "the viewer may read the record"
    );
    assert!(!String::from_utf8_lossy(&viewed.body).contains("evidence"));
    let refusals = [
        (
            download(&fixture, viewer(), &record, "evidence", Some("viewer")).await,
            StatusCode::NOT_FOUND,
        ),
        (
            download(&fixture, clerk("zone-b"), &record, "evidence", None).await,
            StatusCode::NOT_FOUND,
        ),
        (
            download(&fixture, clerk("zone-a"), &record, "missing", None).await,
            StatusCode::NOT_FOUND,
        ),
        (
            download(
                &fixture,
                clerk("zone-a"),
                &Uuid::new_v4().to_string(),
                "evidence",
                None,
            )
            .await,
            StatusCode::NOT_FOUND,
        ),
        (
            download(&fixture, clerk("zone-a"), "not-a-record", "evidence", None).await,
            StatusCode::NOT_FOUND,
        ),
        (
            download(
                &fixture,
                claims("viewer", "zone-a", "application:view"),
                &record,
                "evidence",
                Some("auditor"),
            )
            .await,
            StatusCode::FORBIDDEN,
        ),
    ];
    for (refusal, expected_status) in refusals {
        assert_eq!(refusal.status, expected_status);
        assert!(!refusal.body.windows(EVIDENCE.len()).any(|w| w == EVIDENCE));
        assert!(refusal.headers.get("repr-digest").is_none());
    }
    fixture.finish().await;
}

async fn check_download_refusal(
    fixture: &client_http::ClientFixture,
    claims: VerifiedRequestClaims,
    uri: &str,
    expected: (StatusCode, &str, Option<&str>),
    canaries: &[&str],
) -> Vec<(String, String, String)> {
    let (status, code, field_path) = expected;
    let detail = match code {
        "resource.not-found" => "The requested resource was not found.",
        "profile.not-authorized" => "No access profile admits this caller for this request.",
        "query.invalid" => "The query request is invalid.",
        "request.access-reason-required" => {
            "The access profile requires a valid Registry-Access-Reason header."
        }
        _ => unreachable!("unexpected refusal code {code}"),
    };
    let before = fixture.audit_capture.entries().len();
    let response = send(
        fixture,
        claims,
        Request::builder().uri(uri).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(response.status, status, "{code}: status");
    let problem = response.json();
    assert_eq!(problem["code"].as_str(), Some(code), "{code}: code");
    assert_eq!(problem["detail"].as_str(), Some(detail), "{code}: detail");
    assert_eq!(
        problem.get("fieldPath"),
        field_path.map(Value::from).as_ref(),
        "{code}: fieldPath"
    );
    assert!(
        !response.body.windows(EVIDENCE.len()).any(|w| w == EVIDENCE),
        "{code}: disclosed attachment bytes"
    );
    assert!(response.headers.get("repr-digest").is_none(), "{code}");
    assert!(
        response.headers.get("content-disposition").is_none(),
        "{code}"
    );
    if code == "query.invalid" {
        assert_eq!(problem["type"], registry_breg::problem::type_uri(code));
        assert_eq!(problem["title"], "Bad Request");
        assert_eq!(problem["status"], status.as_u16());
        assert!(problem["traceId"].is_string());
        assert_eq!(
            problem.as_object().unwrap().len(),
            7,
            "extra query disclosure"
        );
    }
    let rendered = problem.to_string();
    for canary in canaries {
        assert!(!rendered.contains(canary), "{code}: echoed canary");
    }
    audited_since(fixture, before)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_download_refusals_audit_the_attachment_operation_without_caller_values() {
    let mut source = record_source();
    source["accessProfiles"]["auditor"]["requireAccessReason"] = json!(true);
    let fixture =
        client_http::ClientFixture::start(compile(source).unwrap(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "early-download-refusals", EVIDENCE).await;
    let before_counts = counts(&fixture).await;
    let record_id = record.to_string();
    let actor = || claims("attachment-audit-actor", "zone-a", "application:manage");
    let overlong_query = format!("?accessProfile={}", "overlong-query-canary".repeat(120));
    let mut observed = Vec::new();
    let mut audit_canaries = vec![
        "attachment-audit-actor",
        "invalid-record-canary",
        "slot-name-canary",
        record_id.as_str(),
    ];

    type EarlyCase<'a> = (
        VerifiedRequestClaims,
        &'a str,
        &'a str,
        &'a str,
        (StatusCode, &'a str),
        &'a str,
        &'a [&'a str],
    );
    let early_cases: [EarlyCase<'_>; 5] = [
        (
            claims("viewer", "zone-a", "application:view"),
            record_id.as_str(),
            "evidence",
            "?accessProfile=viewer",
            (StatusCode::NOT_FOUND, "resource.not-found"),
            DOWNLOAD_OPERATION,
            &["viewer"],
        ),
        (
            actor(),
            "invalid-record-canary",
            "evidence",
            "",
            (StatusCode::NOT_FOUND, "resource.not-found"),
            DOWNLOAD_OPERATION,
            &["invalid-record-canary"],
        ),
        (
            claims("ungranted", "zone-a", "ungranted:scope"),
            record_id.as_str(),
            "evidence",
            "",
            (StatusCode::FORBIDDEN, "profile.not-authorized"),
            DOWNLOAD_OPERATION,
            &["ungranted"],
        ),
        (
            claims("auditor", "zone-a", "application:audit"),
            record_id.as_str(),
            "evidence",
            "?accessProfile=auditor",
            (StatusCode::BAD_REQUEST, "request.access-reason-required"),
            DOWNLOAD_OPERATION,
            &["auditor"],
        ),
        (
            actor(),
            record_id.as_str(),
            "slot-name-canary",
            "",
            (StatusCode::NOT_FOUND, "resource.not-found"),
            "records.application.get:attachment",
            &["slot-name-canary"],
        ),
    ];
    for (claims, target, slot, query, (status, code), operation, canaries) in early_cases {
        let uri = format!("/v1/records/applications/{target}/attachments/{slot}{query}");
        observed.push((
            check_download_refusal(&fixture, claims, &uri, (status, code, None), canaries).await,
            operation,
        ));
    }

    let query_cases: [(&str, &str, &[&str]); 9] = [
        (
            "?unexpected=query-canary",
            "query",
            &["unexpected", "query-canary"],
        ),
        (
            "?accessProfile=clerk&accessProfile=dup-profile-canary",
            "accessProfile",
            &["clerk", "dup-profile-canary"],
        ),
        (
            "?accessProfile=bad-%GG-profile-canary",
            "accessProfile",
            &["bad-%GG-profile-canary", "%GG"],
        ),
        (
            "?malformed-pair-canary",
            "query",
            &["malformed-pair-canary"],
        ),
        (
            "?bad%GGkey=bad-key-value-canary",
            "query",
            &["bad%GGkey", "%GG", "bad-key-value-canary"],
        ),
        (overlong_query.as_str(), "query", &["overlong-query-canary"]),
        (
            "?unknown-name-canary=%GG",
            "query",
            &["unknown-name-canary", "%GG"],
        ),
        ("?accessProfile", "accessProfile", &[]),
        ("?%61ccessProfile", "accessProfile", &["%61ccessProfile"]),
    ];
    let precedence_cases: [(_, &str, &str, &str, &str, &[&str]); 3] = [
        (
            claims("ungranted", "zone-a", "ungranted:scope"),
            "evidence",
            "?accessProfile=clerk&accessProfile=ungranted-dup-canary",
            "accessProfile",
            DOWNLOAD_OPERATION,
            &["clerk", "ungranted-dup-canary"],
        ),
        (
            claims("auditor", "zone-a", "application:audit"),
            "evidence",
            "?unknownParamCanary=auditor-query-canary",
            "query",
            DOWNLOAD_OPERATION,
            &["unknownParamCanary", "auditor-query-canary", "auditor"],
        ),
        (
            actor(),
            "slot-name-canary",
            "?accessProfile=clerk&accessProfile=slot-dup-canary",
            "accessProfile",
            "records.application.get:attachment",
            &["slot-name-canary", "clerk", "slot-dup-canary"],
        ),
    ];
    for (claims, slot, query, field_path, operation, canaries) in query_cases
        .into_iter()
        .map(|(q, fp, c)| (actor(), "evidence", q, fp, DOWNLOAD_OPERATION, c))
        .chain(precedence_cases)
    {
        let uri = format!("/v1/records/applications/{record_id}/attachments/{slot}{query}");
        observed.push((
            check_download_refusal(
                &fixture,
                claims,
                &uri,
                (StatusCode::BAD_REQUEST, "query.invalid", Some(field_path)),
                canaries,
            )
            .await,
            operation,
        ));
        audit_canaries.extend(
            canaries
                .iter()
                .copied()
                .filter(|c| !matches!(*c, "clerk" | "auditor")),
        );
    }

    assert_eq!(counts(&fixture).await, before_counts);
    let audit = serde_json::to_string(&fixture.audit_capture.entries()).unwrap();
    assert_file(
        &download(&fixture, actor(), &record_id, "evidence", Some("clerk")).await,
        EVIDENCE,
    );
    postgres_harness::assert_every_audit_request_answered_once(&fixture.audit_capture.entries());
    fixture.finish().await;
    for canary in audit_canaries {
        assert!(!audit.contains(canary));
    }
    for (entries, operation) in observed {
        assert_eq!(
            entries,
            [("refusal".to_owned(), String::new(), operation.to_owned())]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tombstoned_record_and_its_file_have_the_same_concealed_read() {
    let mut source = record_source();
    source["recordTypes"]["application"]["tombstone"] = json!(true);
    let fixture =
        client_http::ClientFixture::start(compile(source).unwrap(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "lifecycle-file", EVIDENCE).await;
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );
    let entity = &fixture.registry.entities()["application"];
    fixture.database.admin.execute(&format!(
        "UPDATE registry_data.\"{}\" SET record_lifecycle='tombstoned', record_revision=record_revision+1 WHERE record_id=$1",
        entity.physical_table), &[&record]).await.unwrap();
    let (status, body) = get_json(
        &fixture,
        clerk("zone-a"),
        &format!("/v1/records/applications/{record}"),
    )
    .await;
    let file = download(
        &fixture,
        clerk("zone-a"),
        &record.to_string(),
        "evidence",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(file.status, status);
    assert_eq!(file.json()["code"], body["code"]);
    assert!(file.headers.get("repr-digest").is_none());
    assert!(!file
        .body
        .windows(EVIDENCE.len())
        .any(|bytes| bytes == EVIDENCE));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_disclosure_condition_conceals_its_file_under_the_same_get_relation() {
    let mut source = record_source();
    source["recordTypes"]["application"]
        .as_object_mut()
        .unwrap()
        .remove("hooks");
    source["recordTypes"]["application"]["disclosureConditions"] = json!({
        "withhold-application":{"when":{"field":"name","in":["Withheld applicant"]},
            "withhold":"record","exemptProfiles":["clerk"]}});
    let fixture =
        client_http::ClientFixture::start(compile(source).unwrap(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "disclosure-file", EVIDENCE).await;
    let reader = || claims("auditor", "zone-a", "application:audit");
    let uri = format!("/v1/records/applications/{record}?accessProfile=auditor");
    assert_eq!(get_json(&fixture, reader(), &uri).await.0, StatusCode::OK);
    assert_file(
        &download(
            &fixture,
            reader(),
            &record.to_string(),
            "evidence",
            Some("auditor"),
        )
        .await,
        EVIDENCE,
    );
    let entity = &fixture.registry.entities()["application"];
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\"='Withheld applicant' WHERE record_id=$1",
                entity.physical_table, entity.fields["name"].physical_name
            ),
            &[&record],
        )
        .await
        .unwrap();
    let (status, body) = get_json(&fixture, reader(), &uri).await;
    let file = download(
        &fixture,
        reader(),
        &record.to_string(),
        "evidence",
        Some("auditor"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(file.status, status);
    assert_eq!(file.json()["code"], body["code"]);
    assert!(file.headers.get("repr-digest").is_none());
    assert!(!file
        .body
        .windows(EVIDENCE.len())
        .any(|bytes| bytes == EVIDENCE));
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_action_refuses_a_completed_rejected_verdict_and_keeps_approved_and_unseen_files()
{
    use registry_breg::attachment_verification::AttachmentVerification;
    use registry_platform_config::{AttachmentVerifierConfig, SecretProvider, SecretResolver};
    use registry_platform_objectstore::{HttpVerifierSettings, VerifierNamespace};

    const REJECTED: &[u8] = b"synthetic-rejected-file";
    const APPROVED: &[u8] = b"synthetic-approved-file";
    const UNSEEN: &[u8] = b"synthetic-unseen-file";
    let secrets = tempfile::tempdir().unwrap();
    let credential = secrets.path().join("verifier");
    std::fs::write(&credential, b"synthetic-verifier-token").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let resolver = SecretResolver::new([SecretProvider::File], secrets.path()).unwrap();
    let config: AttachmentVerifierConfig = serde_json::from_value(json!({
        "url":"http://127.0.0.1:1/verify", "policyId":"synthetic-policy",
        "authorizationRef":"secret:file/verifier", "attemptTimeoutMilliseconds":2000
    }))
    .unwrap();
    let verification = AttachmentVerification::Http(std::sync::Arc::new(
        HttpVerifierSettings::from_config_without_peer_policy(&config)
            .unwrap()
            .activate(
                VerifierNamespace {
                    binding_domain: "breg-attachment-verification-http-v1",
                    max_content_bytes: registry_breg::contract::MAX_ATTACHMENT_BYTES as u64,
                },
                &resolver,
            )
            .unwrap(),
    ));
    let policy = verification.binding_digest();
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry(),
        clerk("zone-a"),
        move |mutations| mutations.with_attachment_verification(verification),
    )
    .await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_attachment_storage_binding
               (singleton, backend_id, verification_policy) VALUES (true, 'database', $1)",
            &[&policy],
        )
        .await
        .unwrap();
    // Synthetic stored files whose verification has already completed.
    for (bytes, verdict) in [(REJECTED, "rejected"), (APPROVED, "approved")] {
        let hash = sha256_hex(bytes);
        fixture
            .database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_attachment_blobs
               (sha256, byte_size, backend_id, content, state)
             VALUES ($1, $2, 'database', $3, 'live')",
                &[&hash, &(bytes.len() as i64), &bytes],
            )
            .await
            .unwrap();
        fixture
            .database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_attachment_verification
               (sha256, policy_digest, content_type, verdict) VALUES ($1, $2, 'text/plain', $3)",
                &[&hash, &policy, &verdict],
            )
            .await
            .unwrap();
    }
    let before = counts(&fixture).await;
    let refused = invoke(
        &fixture,
        clerk("zone-a"),
        "register-rejected",
        register_input(programme),
        Some(json!({"evidence":file("text/plain", REJECTED)})),
    )
    .await;
    let after = counts(&fixture).await;
    let observed = (
        refused.status,
        refused.code(),
        after.applications,
        after.references,
        after.live_references,
        after.blobs,
        after.outbox,
    );

    let approved = register(&fixture, programme, "register-approved", APPROVED).await;
    let unseen = register(&fixture, programme, "register-unseen", UNSEEN).await;
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &approved.to_string(),
            "evidence",
            None,
        )
        .await,
        APPROVED,
    );
    assert_eq!(
        download(
            &fixture,
            clerk("zone-a"),
            &unseen.to_string(),
            "evidence",
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND,
        "an unseen file still commits and waits for verification"
    );
    let pending: String = fixture
        .database
        .admin
        .query_one(
            "SELECT verdict FROM registry_internal.registry_attachment_verification
         WHERE sha256=$1 AND policy_digest=$2 AND content_type='text/plain'",
            &[&sha256_hex(UNSEEN), &policy],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(pending, "pending");
    fixture.finish().await;
    assert_eq!(
        observed,
        (
            StatusCode::PRECONDITION_FAILED,
            "precondition.failed".to_owned(),
            before.applications,
            before.references,
            before.live_references,
            before.blobs,
            before.outbox
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_waiting_for_or_refused_by_verification_is_concealed() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "register-verified", EVIDENCE)
        .await
        .to_string();
    // Pin a verification policy over the stored file, as a binding that
    // turns verification on does. No verdict means the file is pending.
    let policy = format!("sha256:{}", "a".repeat(64));
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_attachment_storage_binding
                SET verification_policy = $1",
            &[&policy],
        )
        .await
        .unwrap();
    let concealed = |response: Exchange| {
        assert_eq!(response.status, StatusCode::NOT_FOUND);
        assert!(!response.body.windows(EVIDENCE.len()).any(|w| w == EVIDENCE));
        assert!(response.headers.get("repr-digest").is_none());
    };
    concealed(download(&fixture, clerk("zone-a"), &record, "evidence", None).await);
    let verdict = |verdict: &'static str| {
        let admin = &fixture.database.admin;
        let policy = policy.clone();
        async move {
            admin
                .execute(
                    "INSERT INTO registry_internal.registry_attachment_verification
                       (sha256, policy_digest, content_type, verdict)
                     VALUES ($1, $2, 'text/plain', $3)
                     ON CONFLICT (sha256, policy_digest, content_type)
                     DO UPDATE SET verdict = EXCLUDED.verdict",
                    &[&sha256_hex(EVIDENCE), &policy, &verdict],
                )
                .await
                .unwrap();
        }
    };
    verdict("approved").await;
    assert_file(
        &download(&fixture, clerk("zone-a"), &record, "evidence", None).await,
        EVIDENCE,
    );
    verdict("rejected").await;
    concealed(download(&fixture, clerk("zone-a"), &record, "evidence", None).await);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_commit_leaves_neither_the_record_nor_the_file() {
    for fault in [
        MutationFaultPoint::BeforeTerminalAudit,
        MutationFaultPoint::BeforeIdempotency,
        MutationFaultPoint::BeforeCommit,
    ] {
        let fixture =
            client_http::ClientFixture::start_with_mutations(registry(), clerk("zone-a"), |m| {
                m.with_fault_for_test(fault)
            })
            .await;
        let programme = insert_programme(&fixture, true, "zone-a").await;
        let response = invoke(
            &fixture,
            clerk("zone-a"),
            "register-fault",
            register_input(programme),
            Some(json!({"evidence":file("text/plain", EVIDENCE)})),
        )
        .await;
        // The fault fired inside the write, not at request validation.
        assert_eq!(
            response.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{fault:?}: {}",
            String::from_utf8_lossy(&response.body)
        );
        let after = counts(&fixture).await;
        assert_eq!(after.applications, 0, "{fault:?}");
        assert_eq!(after.references, 0, "{fault:?}");
        assert_eq!(after.blobs, 0, "{fault:?}");
        assert_eq!(after.outbox, 0, "{fault:?}");
        fixture.finish().await;
    }
    // The same request without a fault commits the record, the file and the
    // outbox row together.
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    register(&fixture, programme, "register-fault", EVIDENCE).await;
    let after = counts(&fixture).await;
    assert_eq!(after.applications, 1);
    assert_eq!(after.references, 1);
    assert_eq!(after.blobs, 1);
    assert!(after.outbox > 0);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_refusal_leaves_no_record_and_no_file() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let open = insert_programme(&fixture, true, "zone-a").await;
    let closed = insert_programme(&fixture, false, "zone-a").await;
    let mut wrong_digest = file("text/plain", EVIDENCE);
    wrong_digest["sha256"] = json!(sha256_hex(b"different"));
    let mut empty = file("text/plain", b"");
    empty["sha256"] = json!(sha256_hex(b""));
    let cases = [
        (
            "content-type",
            open,
            Some(json!({"evidence":file("image/png", EVIDENCE)})),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "attachment.content-type",
        ),
        (
            "too-large",
            open,
            Some(json!({"evidence":file("text/plain", &[b'a'; 65])})),
            StatusCode::PAYLOAD_TOO_LARGE,
            "attachment.too-large",
        ),
        // Far past the slot, the body itself outgrows what the Action reads.
        // It is the same refusal, not a malformed request.
        (
            "far-too-large",
            open,
            Some(json!({"evidence":file("text/plain", &vec![b'a'; 3 * 1024 * 1024])})),
            StatusCode::PAYLOAD_TOO_LARGE,
            "attachment.too-large",
        ),
        (
            "digest",
            open,
            Some(json!({"evidence":wrong_digest})),
            StatusCode::UNPROCESSABLE_ENTITY,
            "attachment.digest-mismatch",
        ),
        ("missing", open, None, StatusCode::BAD_REQUEST, ""),
        (
            "unknown",
            open,
            Some(
                json!({"evidence":file("text/plain", EVIDENCE),"other":file("text/plain", EVIDENCE)}),
            ),
            StatusCode::BAD_REQUEST,
            "",
        ),
        (
            "empty",
            open,
            Some(json!({"evidence":empty})),
            StatusCode::BAD_REQUEST,
            "",
        ),
        (
            "guard",
            closed,
            Some(json!({"evidence":file("text/plain", EVIDENCE)})),
            StatusCode::PRECONDITION_FAILED,
            "action.guard-failed",
        ),
    ];
    for (name, programme, attachments, status, code) in cases {
        let response = invoke(
            &fixture,
            clerk("zone-a"),
            &format!("refusal-{name}"),
            register_input(programme),
            attachments,
        )
        .await;
        assert_eq!(
            response.status,
            status,
            "{name}: {}",
            String::from_utf8_lossy(&response.body)
        );
        if !code.is_empty() {
            assert_eq!(response.code(), code, "{name}");
        }
        let after = counts(&fixture).await;
        assert_eq!(after.applications, 0, "{name}");
        assert_eq!(after.references, 0, "{name}");
        assert_eq!(after.blobs, 0, "{name}");
    }
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_once_slot_refuses_a_second_file_even_after_erasure() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "register-once", EVIDENCE).await;
    // The storage layer is the only second writer part A has: a create
    // effect cannot reach an existing record. It runs as the table owner.
    let second = |bytes: &'static [u8]| {
        let database = &fixture.database;
        async move {
            let (mut migration, task) = database.connect_migration().await;
            let result = registry_breg::attachment_store::test_support::attach_record(
                &mut migration,
                "application",
                record,
                "evidence",
                "text/plain",
                bytes,
                2,
            )
            .await;
            drop(migration);
            task.abort();
            result
        }
    };
    assert!(matches!(
        second(b"replacement").await,
        Err(MutationError::AttachmentSlotWriteOnce)
    ));
    assert!(matches!(
        second(EVIDENCE).await,
        Err(MutationError::AttachmentSlotWriteOnce)
    ));
    let outcome = erase_history_and_files(&fixture, record).await;
    let requested = fixture
        .database
        .audit_entries()
        .into_iter()
        .rfind(|entry| {
            entry["schema"] == registry_breg::history_erasure::HISTORY_ERASURE_AUDIT_SCHEMA
                && entry["phase"] == "request"
        })
        .expect("the erasure has a request entry");
    assert_eq!(requested["record"]["recordType"], "application");
    assert_eq!(requested["record"]["eraseThroughRevision"], 1);
    assert_eq!(requested["record"]["eraseFiles"], json!(["evidence"]));
    assert!(!requested.to_string().contains(&record.to_string()));
    assert_eq!(outcome.erased_file_reference_count, 1);
    assert_eq!(outcome.kept_file_reference_count, 0);
    assert!(matches!(
        second(b"replacement").await,
        Err(MutationError::AttachmentSlotWriteOnce)
    ));
    let after = counts(&fixture).await;
    assert_eq!(after.references, 1);
    assert_eq!(after.live_references, 0);
    assert_eq!(after.blobs, 0, "refused writes leave no bytes behind");
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn history_erasure_keeps_current_files_and_clears_their_attribution() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "keep-history-file", EVIDENCE).await;
    let rename = submit_proposal(
        &fixture,
        "rename",
        json!({"target":record.to_string(),"value":"Renamed applicant"}),
        &[],
        "keep-history-rename",
    )
    .await;
    apply_proposal(&fixture, &rename, "keep-history-rename")
        .await
        .unwrap();
    let outcome = erase_history_through(&fixture, record, 1).await;
    assert_eq!(outcome.erased_file_reference_count, 0);
    assert_eq!(outcome.kept_file_reference_count, 1);
    assert_eq!(outcome.removed_proposal_link_count, 0);
    assert_erasure_audit(&fixture, &outcome);
    let response = download(
        &fixture,
        clerk("zone-a"),
        &record.to_string(),
        "evidence",
        None,
    )
    .await;
    let metadata = fixture
        .database
        .admin
        .query_one(
            "SELECT erased_at IS NULL, attached_at IS NULL, attached_by IS NULL
           FROM registry_internal.registry_record_attachments WHERE record_id=$1",
            &[&record],
        )
        .await
        .unwrap();
    let state = (
        metadata.get::<_, bool>(0),
        metadata.get::<_, bool>(1),
        metadata.get::<_, bool>(2),
    );
    fixture.finish().await;
    assert_file(&response, EVIDENCE);
    assert_eq!(state, (true, true, true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_erasure_removes_the_reference_then_the_bytes_nothing_else_refers_to() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let first = register(&fixture, programme, "register-shared-a", EVIDENCE).await;
    let second = register(&fixture, programme, "register-shared-b", EVIDENCE).await;
    let shared = counts(&fixture).await;
    assert_eq!(shared.references, 2);
    assert_eq!(shared.blobs, 1, "equal bytes are stored once");

    let outcome = erase_history_and_files(&fixture, first).await;
    assert_eq!(outcome.erased_file_reference_count, 1);
    assert_eq!(outcome.kept_file_reference_count, 0);
    assert_erasure_audit(&fixture, &outcome);
    let after_first = counts(&fixture).await;
    assert_eq!(after_first.live_references, 1);
    assert_eq!(
        after_first.blobs, 1,
        "the other record still refers to the bytes"
    );
    assert_eq!(
        download(
            &fixture,
            clerk("zone-a"),
            &first.to_string(),
            "evidence",
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &second.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );
    let erased = fixture
        .database
        .admin
        .query_one(
            "SELECT erased_at IS NOT NULL, attached_by IS NULL, attached_at IS NULL,
                    sha256 IS NULL AND content_type IS NULL AND byte_size IS NULL
                    AND attached_revision IS NULL
               FROM registry_internal.registry_record_attachments WHERE record_id = $1",
            &[&first],
        )
        .await
        .unwrap();
    assert!(erased.get::<_, bool>(0));
    assert!(erased.get::<_, bool>(1));
    assert!(erased.get::<_, bool>(2));
    let marker_is_scrubbed = erased.get::<_, bool>(3);

    erase_history_and_files(&fixture, second).await;
    let after_second = counts(&fixture).await;
    assert_eq!(after_second.live_references, 0);
    assert_eq!(after_second.blobs, 0, "unreferenced bytes are removed");
    let digest = sha256_hex(EVIDENCE);
    for entries in [
        fixture.database.audit_entries(),
        fixture.audit_capture.entries(),
    ] {
        assert!(
            !serde_json::to_string(&entries).unwrap().contains(&digest),
            "the audit holds no file digest"
        );
    }
    let retained: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM registry_internal.registry_outbox
                  WHERE position($1::text in payload::text)>0)
              + (SELECT count(*) FROM registry_internal.registry_idempotency
                  WHERE position($1::text in convert_from(response_body, 'UTF8'))>0)",
            &[&digest],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        retained, 0,
        "outbox and held responses retain no file digest"
    );
    let invalid_live = fixture.database.admin.execute(
        "UPDATE registry_internal.registry_record_attachments SET erased_at=NULL WHERE record_id=$1",
        &[&first],
    ).await.expect_err("a live reference requires file metadata");
    assert_eq!(
        invalid_live.code(),
        Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
    );
    fixture.finish().await;
    assert!(
        marker_is_scrubbed,
        "an erased slot retains only its key and erasure time"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retained_file_can_be_erased_after_its_history_is_gone() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "erase-file-later", EVIDENCE).await;
    let first = erase_history(&fixture, record).await;
    assert!(first.coverage_ready);
    assert_eq!(first.kept_file_reference_count, 1);
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );
    let second = try_erase_history(&fixture, record, 1, &["evidence".to_owned()]).await;
    if let Ok(outcome) = &second {
        assert_eq!(outcome.erased_revision_count, 0);
        assert_eq!(outcome.erased_file_reference_count, 1);
        assert_eq!(outcome.kept_file_reference_count, 0);
        assert_eq!(outcome.removed_proposal_link_count, 0);
        assert_eq!(outcome.coverage_ready, first.coverage_ready);
        assert_eq!(
            outcome.unavailable_after_position,
            first.unavailable_after_position
        );
        assert_erasure_audit(&fixture, outcome);
        assert_eq!(
            download(
                &fixture,
                clerk("zone-a"),
                &record.to_string(),
                "evidence",
                None
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            try_erase_history(&fixture, record, 1, &["evidence".to_owned()]).await,
            Err(HistoryErasureError::TargetUnavailable),
            "a repeated file-only no-op stays refused"
        );
        assert_eq!(
            try_erase_history(&fixture, record, 1, &[]).await,
            Err(HistoryErasureError::TargetUnavailable),
            "empty history without a selected file stays refused"
        );
    }
    fixture.finish().await;
    second.expect("the same acknowledged operation can erase a named current file later");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn history_erasure_refuses_an_undeclared_file_slot_before_any_erasure() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "unknown-erase-slot", EVIDENCE).await;
    let before = revisions(&fixture).await;
    let audit_before = fixture.database.audit_entries().len();
    for slots in [
        vec!["undeclared".to_owned()],
        vec!["evidence".to_owned(), "evidence".to_owned()],
    ] {
        let result = try_erase_history(&fixture, record, 1, &slots).await;
        assert_eq!(result, Err(HistoryErasureError::InvalidInput));
    }
    assert_eq!(revisions(&fixture).await, before);
    assert_eq!(fixture.database.audit_entries().len(), audit_before);
    assert_eq!(counts(&fixture).await.live_references, 1);
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_erasure_never_removes_bytes_a_record_refers_to() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let record = register(&fixture, programme, "register-proposal", EVIDENCE).await;
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let action = metadata.value.select_action("rename", "clerk").unwrap();
    let input = registry_breg_client::BRegActionInvocationRequest::new(
        &action,
        json!({"target":record.to_string(),"value":"Renamed"})
            .as_object()
            .unwrap()
            .clone(),
        None,
    )
    .unwrap();
    let draft = client
        .start_proposal(&action, &input, &key("rename-start"))
        .await
        .unwrap()
        .value;
    // The storage layer stores equal bytes once, so this Proposal reference
    // and the record reference share one blob row.
    let uploaded = client
        .upload_proposal_attachment(
            &draft,
            "support",
            "text/plain",
            EVIDENCE,
            &key("rename-upload"),
        )
        .await
        .unwrap()
        .value;
    assert_eq!(counts(&fixture).await.blobs, 1);
    let submit = client
        .prepare_proposal(&uploaded, "submit", json!({}), &key("rename-submit"))
        .unwrap();
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    let apply = client
        .prepare_proposal(
            &submitted,
            "apply",
            json!({"submissionVersion":1,"effectDigest":submitted.effect_digest().unwrap(),
                "reason":"rename-reason"}),
            &key("rename-apply"),
        )
        .unwrap();
    let applied = client.execute_proposal(&apply).await.unwrap().value;
    assert_eq!(applied.state(), BRegProposalState::Applied);
    let (mut migration, task) = fixture.database.connect_migration().await;
    let erasure = registry_breg::proposal_retention::erase_proposal_detail(
        &mut migration,
        &fixture.registry,
        registry_breg::proposal_retention::ProposalDetailErasureScope {
            action_id: "rename",
            proposal_id: Uuid::parse_str(applied.id()).unwrap(),
            submission_version: 1,
        },
    )
    .await
    .unwrap();
    assert_eq!(erasure.attachment_references, 1);
    drop(migration);
    task.abort();
    let scrubbed: bool = fixture
        .database
        .admin
        .query_one(
            "SELECT erased_at IS NOT NULL AND sha256 IS NULL AND content_type IS NULL
                AND byte_size IS NULL AND uploaded_at IS NULL AND uploaded_by IS NULL
           FROM registry_internal.registry_proposal_attachments WHERE proposal_id=$1",
            &[&Uuid::parse_str(applied.id()).unwrap()],
        )
        .await
        .unwrap()
        .get(0);
    let state = fixture
        .database
        .admin
        .query_one(
            "SELECT state FROM registry_internal.registry_attachment_blobs WHERE sha256 = $1",
            &[&sha256_hex(EVIDENCE)],
        )
        .await
        .unwrap();
    assert_eq!(state.get::<_, String>(0), "live");
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );
    fixture.finish().await;
    assert!(
        scrubbed,
        "an erased Proposal file retains only its slot identity and erasure time"
    );
}

/// The built-in executor applies `enrol`. Its create effect promotes the
/// `document` file by reference to the bytes the Proposal stored. Erasing
/// the Proposal keeps those bytes and removes the `note` file nothing
/// promoted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_applied_proposal_promotes_its_file_by_reference_and_erasure_keeps_it() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let submitted = submit_proposal(
        &fixture,
        "enrol",
        enrol_input(programme, "Enrolled applicant"),
        &[("document", EVIDENCE), ("note", FILE_CANARY)],
        "enrol-promote",
    )
    .await;
    let before = counts(&fixture).await;
    assert_eq!(before.blobs, 2);
    assert_eq!(before.references, 0);

    assert_eq!(
        run_automatic(&fixture, &submitted).await,
        ("applied".to_owned(), None)
    );
    let record = *application_ids(&fixture, "Enrolled applicant")
        .await
        .first()
        .expect("the applied Proposal created the record");
    let after = counts(&fixture).await;
    assert_eq!(after.applications, before.applications + 1);
    assert_eq!(after.blobs, before.blobs, "promotion copies no bytes");
    assert_eq!(
        record_references(&fixture).await,
        BTreeSet::from([(record, "evidence".to_owned(), sha256_hex(EVIDENCE), 1)])
    );
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );

    assert_eq!(erase_proposal(&fixture, "enrol", &submitted).await, 2);
    assert_eq!(
        blob_hashes(&fixture).await,
        BTreeSet::from([sha256_hex(EVIDENCE)]),
        "the promoted bytes stay and the unpromoted bytes are gone"
    );
    assert_eq!(counts(&fixture).await.blobs, 1);
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );

    fixture.finish().await;
}

/// The record source with the clerk reading application history.
fn history_source() -> Value {
    let mut source = record_source();
    let application = &mut source["accessProfiles"]["clerk"]["permissions"]["records"][0];
    application["operations"] = json!(["get", "list", "revisions"]);
    application["revisionAccess"] = json!(true);
    source
}

async fn get_json(
    fixture: &client_http::ClientFixture,
    claims: VerifiedRequestClaims,
    uri: &str,
) -> (StatusCode, Value) {
    let response = send(
        fixture,
        claims,
        Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    (response.status, response.json())
}

/// The Proposal ids record history links, newest revision first.
async fn history_links(fixture: &client_http::ClientFixture, record: Uuid) -> Vec<Value> {
    let (status, history) = get_json(
        fixture,
        clerk("zone-a"),
        &format!("/v1/records/applications/{record}/revisions"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    history["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["proposal"]["proposalId"].clone())
        .collect()
}

/// `enrol` creates a record and promotes its file at revision 1, and a
/// `rename` Proposal writes revision 2. History erasure through revision 1
/// keeps the promoted file and removes the link to the Proposal that wrote
/// that revision. Each Proposal still reads, only `rename` names a revision,
/// and the Record keeps the file after `enrol` detail is erased. After history
/// erasure through revision 2, a current read of `rename` names no revision,
/// while a retry of its apply returns the receipt as first issued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn history_erasure_keeps_a_promoted_file_and_removes_the_link_to_the_erased_revision() {
    let fixture =
        client_http::ClientFixture::start(compile(history_source()).unwrap(), clerk("zone-a"))
            .await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let enrol = submit_proposal(
        &fixture,
        "enrol",
        enrol_input(programme, "Erased applicant"),
        &[("document", EVIDENCE)],
        "erase-enrol",
    )
    .await;
    assert_eq!(
        run_automatic(&fixture, &enrol).await,
        ("applied".to_owned(), None)
    );
    let record = *application_ids(&fixture, "Erased applicant")
        .await
        .first()
        .expect("the applied Proposal created the record");
    let rename = submit_proposal(
        &fixture,
        "rename",
        json!({"target":record.to_string(),"value":"Renamed applicant"}),
        &[],
        "erase-rename",
    )
    .await;
    let renamed = apply_proposal(&fixture, &rename, "erase-rename")
        .await
        .unwrap();
    assert_eq!(renamed.state(), BRegProposalState::Applied);
    assert_eq!(
        history_links(&fixture, record).await,
        vec![json!(rename.id()), json!(enrol.id())],
        "each Proposal-written revision links its Proposal before erasure"
    );

    let outcome = erase_history(&fixture, record).await;
    assert_eq!(outcome.erased_file_reference_count, 0);
    assert_eq!(outcome.kept_file_reference_count, 1);
    assert_eq!(outcome.removed_proposal_link_count, 1);
    assert_erasure_audit(&fixture, &outcome);

    assert!(
        !record_references(&fixture).await.is_empty(),
        "the promoted file is current state of the Record"
    );
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );
    assert_eq!(
        blob_hashes(&fixture).await,
        BTreeSet::from([sha256_hex(EVIDENCE)]),
        "the enrol Proposal still refers to the bytes"
    );
    assert_eq!(
        history_links(&fixture, record).await,
        vec![json!(rename.id())],
        "history keeps the surviving revision's link and names no erased revision"
    );
    let (status, erased) = get_json(
        &fixture,
        clerk("zone-a"),
        &format!("/v1/records/applications/{record}/revisions/1"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{erased}");
    let (status, enrolled) = get_json(
        &fixture,
        clerk("zone-a"),
        &format!("/v1/proposals/{}", enrol.id()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    assert_eq!(enrolled["state"], "applied", "{enrolled}");
    assert_eq!(
        enrolled["application"]["resultLinks"],
        json!([]),
        "the Proposal names no erased revision"
    );
    let (status, current) = get_json(
        &fixture,
        clerk("zone-a"),
        &format!("/v1/proposals/{}", rename.id()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{current}");
    assert_eq!(
        current["application"]["resultLinks"],
        json!([{"recordType":"application","recordId":record.to_string(),"revision":2}]),
        "{current}"
    );
    let client = &fixture.http.client;
    let retained = client.read_proposal(&enrol).await.unwrap().value;
    assert_eq!(
        client
            .download_proposal_attachment(&retained, "document")
            .await
            .expect("the Proposal keeps its own file")
            .value
            .as_bytes(),
        EVIDENCE
    );

    assert_eq!(erase_proposal(&fixture, "enrol", &enrol).await, 1);
    // `retained` still carries the download link read before this erasure.
    let error = client
        .download_proposal_attachment(&retained, "document")
        .await
        .expect_err("erasing the Proposal's detail ends the file download");
    assert_eq!(error.status(), Some(404));
    assert_eq!(
        blob_hashes(&fixture).await,
        BTreeSet::from([sha256_hex(EVIDENCE)]),
        "the Record keeps the bytes after the Proposal is erased"
    );
    let (status, enrolled) = get_json(
        &fixture,
        clerk("zone-a"),
        &format!("/v1/proposals/{}", enrol.id()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    assert_eq!(enrolled["state"], "applied", "{enrolled}");

    let outcome = erase_history_through(&fixture, record, 2).await;
    assert_eq!(outcome.kept_file_reference_count, 1);
    assert_eq!(outcome.removed_proposal_link_count, 1);
    assert_erasure_audit(&fixture, &outcome);
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );

    let (status, current) = get_json(
        &fixture,
        clerk("zone-a"),
        &format!("/v1/proposals/{}", rename.id()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{current}");
    assert_eq!(
        current["application"]["resultLinks"],
        json!([]),
        "{current}"
    );
    let replayed = apply_proposal(&fixture, &rename, "erase-rename")
        .await
        .expect("the same caller retries the apply with its key");
    assert_eq!(
        serde_json::to_value(replayed.application()).unwrap(),
        serde_json::to_value(renamed.application()).unwrap(),
        "the receipt answers as first issued"
    );
    fixture.finish().await;
}

async fn create_programme(fixture: &client_http::ClientFixture) -> Uuid {
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.programme.create", "clerk")
        .unwrap()
    else {
        panic!("records.programme.create is a create binding")
    };
    let Value::Object(data) = json!({"open":true,"jurisdiction":"zone-a"}) else {
        unreachable!("create payload is an object")
    };
    let created = client
        .create_record(
            &create,
            &BRegCreateRequest::new(data).unwrap(),
            &key("rebaseline-programme"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    created.value.data.record_id.parse().unwrap()
}

/// Records that `application.name` was flipped with `erase-and-rebaseline`
/// by a later activation, so the revisions written so far are the pre-flip
/// ones. It writes the two ledger rows the lifecycle reads and encrypts nothing.
async fn record_erase_and_rebaseline_flip(
    fixture: &client_http::ClientFixture,
    migration: &tokio_postgres::Client,
) {
    let boundary = Uuid::from_u128(0xF11F).to_string();
    migration
        .execute(
            "INSERT INTO registry_internal.registry_migrations
                 (activation_id, apply_order, package_digest, predecessor_package_digest,
                  registry_revision, plan_kind, migration_kind, statement_checksums,
                  artifact_paths, artifact_checksums, outcome, completed_at, applied_at,
                  role_mode, runtime_role)
             SELECT $1::text::uuid, apply_order + 1, $2, package_digest, registry_revision,
                    'successor', 'metadata-only', ARRAY[]::text[], ARRAY[]::text[],
                    ARRAY[]::text[], 'applied', transaction_timestamp(),
                    transaction_timestamp(), role_mode, runtime_role
               FROM registry_internal.registry_migrations
              WHERE activation_id::text = $3",
            &[
                &boundary,
                &format!("sha256:{}", sha256_hex(boundary.as_bytes())),
                &fixture.identity.activation_id,
            ],
        )
        .await
        .expect("the boundary activation inserts");
    migration
        .execute(
            "INSERT INTO registry_internal.registry_field_encryption_flips
                 (entity_id, field_id, boundary_package_revision, history_choice,
                  history_commit_position, sealed_row_count, sealed_journal_row_count,
                  accepted_plaintext_journal_row_count,
                  accepted_proposal_target_row_count,
                  accepted_proposal_submission_row_count,
                  accepted_idempotency_row_count, accepted_outbox_row_count)
             SELECT 'application', 'name', $1, 'erase-and-rebaseline', latest_position + 1,
                    0, 0, 0, 0, 0, 0, 0
               FROM registry_internal.registry_commit_head WHERE singleton",
            &[&boundary],
        )
        .await
        .expect("the flip inserts");
}

/// The `erase-and-rebaseline` lifecycle erases the pre-flip revision an
/// applied Proposal wrote and completes. That Proposal stays applied, its
/// frozen snapshot of the field's plaintext is erased so it names no erased
/// revision, and the record keeps its file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn erase_and_rebaseline_erases_a_revision_a_proposal_wrote() {
    // The rebaseline checks each live row against its journal, so the
    // programme is created through the API instead of by `insert_programme`.
    let mut source = history_source();
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["records"][1];
    grant["operations"] = json!(["create", "get", "list"]);
    grant["writableFields"] = json!(["open", "jurisdiction"]);
    let fixture =
        client_http::ClientFixture::start(compile(source).unwrap(), clerk("zone-a")).await;
    let programme = create_programme(&fixture).await;
    let enrol = submit_proposal(
        &fixture,
        "enrol",
        enrol_input(programme, "Rebaselined applicant"),
        &[("document", EVIDENCE)],
        "rebaseline-enrol",
    )
    .await;
    assert_eq!(
        run_automatic(&fixture, &enrol).await,
        ("applied".to_owned(), None)
    );
    let record = *application_ids(&fixture, "Rebaselined applicant")
        .await
        .first()
        .expect("the applied Proposal created the record");

    let (mut migration, task) = fixture.database.connect_migration().await;
    record_erase_and_rebaseline_flip(&fixture, &migration).await;
    // The rebaseline keeps the live record's newest revision, so `rename`
    // writes one past the flip, as sealing the live values does.
    let rename = submit_proposal(
        &fixture,
        "rename",
        json!({"target":record.to_string(),"value":"Renamed applicant"}),
        &[],
        "rebaseline-rename",
    )
    .await;
    apply_proposal(&fixture, &rename, "rebaseline-rename")
        .await
        .unwrap();
    let outcome = erase_field_encryption_history(
        &mut migration,
        FieldEncryptionHistoryErasureRequest {
            expected: &fixture.identity,
            migration_role: &fixture.database.migration_role,
            lock_key: RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
            timeouts: HistoryErasureTimeouts::new(Duration::from_secs(5), Duration::from_secs(5))
                .unwrap(),
            audit: &fixture
                .database
                .audit(AuditProfile::production_from_secret_bytes(vec![0x71; 32].into()).unwrap()),
            operator_reference: "operator-reference",
            reason: "retention-request",
            registry: &fixture.registry,
        },
    )
    .await
    .expect("the lifecycle completes");
    drop(migration);
    task.abort();
    assert_eq!(outcome.erased_record_count, 1);
    assert_eq!(outcome.erased_revision_count, 1);

    assert_eq!(
        history_links(&fixture, record).await,
        vec![json!(rename.id())]
    );
    let (status, enrolled) = get_json(
        &fixture,
        clerk("zone-a"),
        &format!("/v1/proposals/{}", enrol.id()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enrolled}");
    assert_eq!(enrolled["state"], "applied", "{enrolled}");
    assert!(enrolled.get("application").is_none(), "{enrolled}");
    let erased: bool = fixture
        .database
        .admin
        .query_one(
            "SELECT snapshot IS NULL AND erased_at IS NOT NULL
               FROM registry_internal.registry_proposal_submissions WHERE proposal_id = $1",
            &[&uuid::Uuid::parse_str(enrol.id()).unwrap()],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        erased,
        "the pre-flip snapshot holding the plaintext is erased"
    );
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );
    fixture.finish().await;
}

/// The record source with an `overseer` profile that reads an `enrol`
/// Proposal only when the record it created is inside its row boundary. The
/// programme the Proposal names is unrestricted, so only the created record
/// bounds the read.
fn overseer_source() -> Value {
    let mut source = record_source();
    source["accessProfiles"]["overseer"] = json!({"principalClaim":"sub",
        "requiredScopes":["application:oversee"],"requiredPurposes":["registry-administration"],
        "permissions":{"proposals":[{"action":"enrol","operations":["get"],"party":"owner",
            "targets":[{"recordType":"programme","rowBoundaries":"unrestricted"},
                {"recordType":"application","rowBoundaries":jurisdiction_boundary()}]}]}});
    source
}

/// An applied Proposal reads only for a caller whose row boundary holds each
/// record it wrote. Erasing the revision it wrote removes the link, not
/// that check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_applied_proposal_stays_bounded_by_a_record_whose_revision_was_erased() {
    let fixture =
        client_http::ClientFixture::start(compile(overseer_source()).unwrap(), clerk("zone-a"))
            .await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let enrol = submit_proposal(
        &fixture,
        "enrol",
        enrol_input(programme, "Bounded applicant"),
        &[("document", EVIDENCE)],
        "bounded-enrol",
    )
    .await;
    assert_eq!(
        run_automatic(&fixture, &enrol).await,
        ("applied".to_owned(), None)
    );
    let record = *application_ids(&fixture, "Bounded applicant")
        .await
        .first()
        .expect("the applied Proposal created the record");
    let path = format!("/v1/proposals/{}?accessProfile=overseer", enrol.id());
    let inside = || claims("clerk", "zone-a", "application:oversee");
    let outside = || claims("clerk", "zone-b", "application:oversee");
    let (status, read) = get_json(&fixture, inside(), &path).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let (status, refused) = get_json(&fixture, outside(), &path).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");

    erase_history(&fixture, record).await;

    let (status, read) = get_json(&fixture, inside(), &path).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["application"]["resultLinks"], json!([]), "{read}");
    let (status, still_refused) = get_json(&fixture, outside(), &path).await;
    assert_eq!(
        (status, &still_refused["code"]),
        (StatusCode::NOT_FOUND, &refused["code"]),
        "{still_refused}"
    );
    fixture.finish().await;
}

/// An optional Proposal slot left empty leaves the record slot empty, and
/// the apply succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_optional_source_leaves_the_record_slot_empty() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let submitted = submit_proposal(
        &fixture,
        "enrol",
        enrol_input(programme, "Applicant without file"),
        &[],
        "enrol-empty",
    )
    .await;
    assert_eq!(
        run_automatic(&fixture, &submitted).await,
        ("applied".to_owned(), None)
    );
    let record = *application_ids(&fixture, "Applicant without file")
        .await
        .first()
        .expect("the applied Proposal created the record");
    assert!(record_references(&fixture).await.is_empty());
    assert_eq!(counts(&fixture).await.blobs, 0);
    assert_eq!(
        download(
            &fixture,
            clerk("zone-a"),
            &record.to_string(),
            "evidence",
            None
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    fixture.finish().await;
}

/// A caller applies `amend` over HTTP. Its create and patch effects both
/// reference the one stored copy of the Proposal file, and the patch fills
/// the empty slot at the record's new revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_and_patch_effects_reference_one_stored_copy() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let enrolled = submit_proposal(
        &fixture,
        "enrol",
        enrol_input(programme, "Applicant to amend"),
        &[],
        "amend-target",
    )
    .await;
    assert_eq!(
        run_automatic(&fixture, &enrolled).await,
        ("applied".to_owned(), None)
    );
    let target = *application_ids(&fixture, "Applicant to amend")
        .await
        .first()
        .unwrap();
    let submitted = submit_proposal(
        &fixture,
        "amend",
        amend_input(target, programme, "Amended applicant"),
        &[("document", EVIDENCE)],
        "amend-empty",
    )
    .await;
    let before = counts(&fixture).await;
    assert_eq!(before.blobs, 1);
    let applied = apply_proposal(&fixture, &submitted, "amend-empty")
        .await
        .expect("both empty slots take the file");
    assert_eq!(applied.state(), BRegProposalState::Applied);
    let after = counts(&fixture).await;
    assert_eq!(after.blobs, before.blobs, "promotion copies no bytes");
    let records = application_ids(&fixture, "Amended applicant").await;
    assert_eq!(records.len(), 2);
    let copy = *records.iter().find(|record| **record != target).unwrap();
    assert_eq!(
        record_references(&fixture).await,
        BTreeSet::from([
            (copy, "evidence".to_owned(), sha256_hex(EVIDENCE), 1),
            (target, "evidence".to_owned(), sha256_hex(EVIDENCE), 2),
        ])
    );
    for record in [copy, target] {
        assert_file(
            &download(
                &fixture,
                clerk("zone-a"),
                &record.to_string(),
                "evidence",
                None,
            )
            .await,
            EVIDENCE,
        );
    }
    fixture.finish().await;
}

/// A second file for a filled write-once slot answers 409
/// `attachment.slot-write-once` over HTTP. The apply rolls back as a whole:
/// the record its create effect wrote, that record's reference and every
/// revision are gone, and the Proposal stays submitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promotion_into_a_filled_slot_answers_409_and_rolls_back_the_whole_apply() {
    let fixture = client_http::ClientFixture::start(registry(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let target = register(&fixture, programme, "register-filled", EVIDENCE).await;
    let submitted = submit_proposal(
        &fixture,
        "amend",
        amend_input(target, programme, "Refused amendment"),
        &[("document", FILE_CANARY)],
        "amend-filled",
    )
    .await;
    let before = counts(&fixture).await;
    let before_revisions = revisions(&fixture).await;
    let before_references = record_references(&fixture).await;

    let error = apply_proposal(&fixture, &submitted, "amend-filled")
        .await
        .expect_err("the filled slot refuses the second file");
    assert_eq!(error.status(), Some(409));
    assert_eq!(
        error.problem_code(),
        Some(registry_breg_client::BRegProblemCode::AttachmentSlotWriteOnce)
    );

    let after = counts(&fixture).await;
    assert_eq!(after.applications, before.applications);
    assert_eq!(after.references, before.references);
    assert_eq!(after.blobs, before.blobs);
    assert_eq!(after.outbox, before.outbox);
    assert_eq!(revisions(&fixture).await, before_revisions);
    assert_eq!(record_references(&fixture).await, before_references);
    assert!(application_ids(&fixture, "Refused amendment")
        .await
        .is_empty());
    assert_file(
        &download(
            &fixture,
            clerk("zone-a"),
            &target.to_string(),
            "evidence",
            None,
        )
        .await,
        EVIDENCE,
    );
    let current = fixture
        .http
        .client
        .read_proposal(&submitted)
        .await
        .unwrap()
        .value;
    assert_eq!(current.state(), BRegProposalState::Submitted);
    fixture.finish().await;
}

/// The fixture plus `pair`, a Proposal Action whose two create effects each
/// promote a different Proposal file, `left` from `first` and `right` from
/// `second`.
fn paired_promotion_source() -> Value {
    let mut source = record_source();
    let slot = |id: &str| {
        json!({"id":id,"required":true,"maximumBytes":64,"contentTypes":["text/plain"],
            "classification":"restricted"})
    };
    let create = |id: &str, from: &str| {
        json!({"id":id,"target":{"recordType":"application"},"operation":"create",
            "set":{"name":{"fromInput":"name"},"jurisdiction":{"fromInput":"jurisdiction"},
                "programme":{"fromInput":"programme"}},
            "attachments":{"evidence":{"fromAttachment":from}}})
    };
    source["actions"]["pair"] = json!({"execution":{"mode":"proposal","proposal":{
            "review":{"type":"none"},"application":{"mode":"manual"},
            "retention":{"mode":"operator-erase"},"attachments":[slot("first"), slot("second")]}},
        "inputs":source["actions"]["enrol"]["inputs"].clone(),
        "plan":{"type":"fixed","effects":[create("left", "first"), create("right", "second")]}});
    let targets = json!([
        {"recordType":"programme","rowBoundaries":jurisdiction_boundary()},
        {"recordType":"application","rowBoundaries":jurisdiction_boundary()}]);
    let clerk = &mut source["accessProfiles"]["clerk"]["permissions"];
    clerk["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({"action":"pair","operations":["start"],"targets":targets.clone()}));
    clerk["proposals"]
        .as_array_mut()
        .unwrap()
        .push(json!({"action":"pair",
        "operations":["get","list","edit","submit","apply"],"party":"owner",
        "readableInputs":["name","jurisdiction","programme"],
        "readableAttachments":["first","second"],"writableAttachments":["first","second"],
        "targets":targets}));
    source
}

/// Calls a session advisory lock `function` on the key the content-hash lock
/// of `bytes` takes, and returns its answer.
async fn hash_lock(client: &tokio_postgres::Client, function: &str, bytes: &[u8]) -> bool {
    client
        .query_one(
            &format!("SELECT {function}(hashtextextended($1, 960))"),
            &[&sha256_hex(bytes)],
        )
        .await
        .unwrap()
        .get(0)
}

/// Promotions lock content hashes in hash order, as the immediate path does,
/// so two applies that share files cannot each hold the hash the other
/// waits for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn promotions_lock_content_hashes_in_hash_order() {
    let fixture = client_http::ClientFixture::start(
        compile(paired_promotion_source()).unwrap(),
        clerk("zone-a"),
    )
    .await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    // `left` runs first and promotes the higher hash, so effect order and
    // hash order disagree.
    let (high, low): (&[u8], &[u8]) = if sha256_hex(b"paired-one") > sha256_hex(b"paired-two") {
        (b"paired-one", b"paired-two")
    } else {
        (b"paired-two", b"paired-one")
    };
    let submitted = submit_proposal(
        &fixture,
        "pair",
        enrol_input(programme, "Paired"),
        &[("first", high), ("second", low)],
        "pair",
    )
    .await;
    // Another apply holds the lower hash.
    let (holder, holder_task) = fixture.database.connect_migration().await;
    assert!(hash_lock(&holder, "pg_try_advisory_lock", low).await);
    let probe = async {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let waiting: i64 = fixture
                    .database
                    .admin
                    .query_one(
                        "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted
                           AND database=(SELECT oid FROM pg_database WHERE datname=current_database())",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiting != 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the apply waits for the lower hash");
        // While it waits, the apply must not hold the higher hash.
        let (prober, prober_task) = fixture.database.connect_migration().await;
        let free = hash_lock(&prober, "pg_try_advisory_lock", high).await;
        if free {
            assert!(hash_lock(&prober, "pg_advisory_unlock", high).await);
        }
        drop(prober);
        prober_task.abort();
        assert!(hash_lock(&holder, "pg_advisory_unlock", low).await);
        free
    };
    let (applied, higher_free) = tokio::join!(apply_proposal(&fixture, &submitted, "pair"), probe);
    holder_task.abort();
    assert!(
        higher_free,
        "an apply waiting for the lower hash holds no higher hash"
    );
    applied.expect("the apply completes once the lower hash is free");
    assert_eq!(counts(&fixture).await.references, 2);
    fixture.finish().await;
}

#[test]
fn declarations_grants_and_effects_are_validated() {
    let refused = |mutate: &dyn Fn(&mut Value), code: &str| {
        let mut source = record_source();
        mutate(&mut source);
        let error = compile(source).expect_err(code);
        assert!(error.contains(code), "{code}: {error}");
    };
    refused(
        &|source| {
            source["recordTypes"]["application"]["attachments"][0]
                .as_object_mut()
                .unwrap()
                .remove("writeOnce");
        },
        "writeOnce",
    );
    refused(
        &|source| {
            source["recordTypes"]["application"]["attachments"][0]["writeOnce"] = json!(false)
        },
        "breg.attachment.write-once-required",
    );
    refused(
        &|source| {
            source["accessProfiles"]["viewer"]["permissions"]["records"][0]
                ["readableAttachments"] = json!(["missing"]);
        },
        "breg.access-profile.attachment-grant-invalid",
    );
    refused(
        &|source| {
            let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["records"][0];
            grant["operations"] = json!(["list"]);
        },
        "breg.access-profile.attachment-grant-invalid",
    );
    refused(
        &|source| {
            source["actions"]["register"]["plan"]["effects"][0]["attachments"] =
                json!({"missing":{"fromAttachment":"evidence"}});
        },
        "breg.action.attachment-invalid",
    );
    refused(
        &|source| {
            source["actions"]["register"]["plan"]["effects"][0]["attachments"] =
                json!({"evidence":{"fromAttachment":"name"}});
        },
        "breg.action.attachment-invalid",
    );
    // `rename` declares only the `support` Proposal slot, so there is no
    // `evidence` file to promote.
    refused(
        &|source| {
            source["actions"]["rename"]["plan"]["effects"][0]["attachments"] =
                json!({"evidence":{"fromAttachment":"evidence"}});
        },
        "breg.action.attachment-invalid",
    );
    // As a Proposal Action, `register` declares no Proposal slot, so its
    // effect names a file nothing can promote.
    refused(
        &|source| {
            source["actions"]["register"]["execution"] = json!({"mode":"proposal","proposal":{"review":{"type":"none"},
                    "application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}});
            source["accessProfiles"]["clerk"]["permissions"]["actions"][0]["operations"] =
                json!(["start"]);
        },
        "breg.action.attachment-invalid",
    );
}

#[test]
fn generated_contracts_publish_the_slot_download_and_the_invoke_file_member() {
    let compiled = registry();
    let artifact = |path: &str| -> Value {
        serde_json::from_slice(&compiled.artifacts().get(path).expect(path).bytes).unwrap()
    };
    let openapi = artifact("generated/openapi.json");
    let download =
        &openapi["paths"]["/v1/records/applications/{record_id}/attachments/evidence"]["get"];
    assert_eq!(
        download["operationId"],
        "records.application.get.attachment.evidence"
    );
    assert_eq!(download["x-registry-attachmentSlot"], "evidence");
    // Only the profiles whose grant names the slot are listed.
    assert_eq!(
        download["x-registry-accessProfiles"],
        json!(["auditor", "clerk"])
    );
    let content = download["responses"]["200"]["content"].as_object().unwrap();
    assert_eq!(
        content.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from(["application/pdf".to_owned(), "text/plain".to_owned()])
    );
    assert_eq!(content["text/plain"]["schema"]["maxLength"], 64);
    assert!(download["responses"]["200"]["headers"]["Repr-Digest"].is_object());
    for (status, code) in [
        ("400", "access-profile.ambiguous"),
        ("403", "profile.not-authorized"),
    ] {
        assert_eq!(
            download["responses"][status]["content"]["application/problem+json"]["examples"][code]
                ["value"]["code"],
            code
        );
    }
    // A record type with no slot has no download path.
    assert!(openapi["paths"]
        .as_object()
        .unwrap()
        .keys()
        .all(
            |path| !path.starts_with("/v1/records/programmes/") || !path.contains("/attachments/")
        ));

    let invoke = artifact("generated/action-schemas/register.invoke.input.schema.json");
    assert!(invoke["required"]
        .as_array()
        .unwrap()
        .contains(&json!("attachments")));
    let files = &invoke["properties"]["attachments"];
    assert_eq!(files["required"], json!(["evidence"]));
    assert_eq!(files["additionalProperties"], json!(false));
    let evidence = &files["properties"]["evidence"];
    assert_eq!(
        evidence["required"],
        json!(["contentType", "sha256", "content"])
    );
    assert_eq!(
        evidence["properties"]["contentType"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["application/pdf".to_owned(), "text/plain".to_owned()])
    );
    assert_eq!(evidence["x-registry-attachmentSlot"], "evidence");
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&invoke)
        .unwrap();
    let programme = Uuid::nil();
    assert!(
        validator.is_valid(&json!({"input":register_input(programme),
        "attachments":{"evidence":file("text/plain", EVIDENCE)}}))
    );
    assert!(!validator.is_valid(&json!({"input":register_input(programme)})));
    assert!(
        !validator.is_valid(&json!({"input":register_input(programme),
        "attachments":{"evidence":file("image/png", EVIDENCE)}}))
    );
    // A Proposal-mode Action carries no record file member.
    let start = artifact("generated/action-schemas/rename.invoke.input.schema.json");
    assert!(start["properties"].get("attachments").is_none());
}

#[test]
fn the_invoke_operation_documents_every_file_refusal() {
    let compiled = registry();
    let openapi: Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let examples = |path: &str, status: &str| -> BTreeSet<String> {
        openapi["paths"][path]["post"]["responses"][status]["content"]["application/problem+json"]
            ["examples"]
            .as_object()
            .map(|examples| examples.keys().cloned().collect())
            .unwrap_or_default()
    };
    for (status, code) in [
        ("413", "attachment.too-large"),
        ("415", "attachment.content-type"),
        ("422", "attachment.digest-mismatch"),
        ("409", "attachment.slot-write-once"),
    ] {
        assert!(
            examples("/v1/actions/register", status).contains(code),
            "{status} {code}"
        );
        // An Action that takes no request files answers none of them.
        assert!(
            !examples("/v1/actions/rename", status).contains(code),
            "{status} {code}"
        );
    }
    assert_eq!(
        openapi["paths"]["/v1/actions/register"]["post"]["responses"]["413"]["content"]
            ["application/problem+json"]["examples"]["attachment.too-large"]["value"]["title"],
        "Content Too Large"
    );
    let register_responses = &openapi["paths"]["/v1/actions/register"]["post"]["responses"];
    let unprocessable = &register_responses["422"]["content"]["application/problem+json"];
    assert_eq!(
        examples("/v1/actions/register", "422"),
        BTreeSet::from(["attachment.digest-mismatch".to_owned()])
    );
    assert_eq!(
        unprocessable["schema"],
        json!({
            "allOf": [
                {"$ref": "#/components/schemas/Problem"},
                {
                    "type": "object",
                    "properties": {
                        "code": {"enum": ["attachment.digest-mismatch"]}
                    }
                }
            ]
        })
    );
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": "#/$defs/response",
            "$defs": {"response": &unprocessable["schema"]},
            "components": &openapi["components"]
        }))
        .unwrap();
    assert!(validator.is_valid(&unprocessable["examples"]["attachment.digest-mismatch"]["value"]));
    assert!(!validator.is_valid(&json!({
        "type": "https://id.registrystack.org/problems/registry-breg/action/refused",
        "title": "Unprocessable Entity",
        "status": 422,
        "detail": "Declared refusal.",
        "code": "action.refused",
        "refusalCode": "blank-name",
        "traceId": "11111111111111111111111111111111"
    })));
    let problem_validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&openapi["components"]["schemas"]["Problem"])
        .unwrap();
    let proposal_rejected = &openapi["paths"]["/v1/proposals/{proposal_id}/submit"]["post"]
        ["responses"]["409"]["content"]["application/problem+json"]["examples"]
        ["proposal.rejected"]["value"];
    let not_found = &register_responses["404"]["content"]["application/problem+json"]["examples"]
        ["resource.not-found"]["value"];
    for (status, expected_codes, out_of_set) in [
        (
            "409",
            &[
                "attachment.slot-write-once",
                "idempotency.key-reused",
                "mutation.conflict",
            ][..],
            proposal_rejected,
        ),
        ("413", &["attachment.too-large"][..], not_found),
        (
            "415",
            &["attachment.content-type", "unsupported.media-type"][..],
            not_found,
        ),
    ] {
        let content = &register_responses[status]["content"]["application/problem+json"];
        assert_eq!(
            content["schema"],
            json!({
                "allOf": [
                    {"$ref": "#/components/schemas/Problem"},
                    {
                        "type": "object",
                        "properties": {
                            "code": {"enum": expected_codes}
                        }
                    }
                ]
            }),
            "status {status} retains shared Problem $ref under allOf with narrowed code.enum"
        );
        let status_validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$ref": "#/$defs/response",
                "$defs": {"response": &content["schema"]},
                "components": &openapi["components"]
            }))
            .unwrap();
        for example in content["examples"].as_object().unwrap().values() {
            assert!(
                problem_validator.is_valid(&example["value"]),
                "status {status} example satisfies shared Problem schema"
            );
            assert!(
                status_validator.is_valid(&example["value"]),
                "status {status} example satisfies narrowed response schema"
            );
        }
        assert!(
            problem_validator.is_valid(out_of_set),
            "status {status} out-of-set probe satisfies shared Problem schema"
        );
        assert!(
            !status_validator.is_valid(out_of_set),
            "status {status} narrowed schema rejects valid out-of-set Problem"
        );
    }
    assert!(openapi["paths"]["/v1/actions/rename"]["post"]["responses"]
        .get("422")
        .is_none());
}

/// `application` keeps a subject access log, and two profiles read `rename`
/// Proposal files under a Proposal Get grant: `file-reader` holds no Record
/// grant, `file-record-reader` also reads `application` Records.
fn proposal_file_source() -> Value {
    let mut source = record_source();
    source["recordTypes"]["application"]["accessLog"] = json!({"subjectField":"name"});
    let files = json!({"action":"rename","operations":["get"],"readableInputs":["target","value"],
        "readableAttachments":["support"],
        "targets":[{"recordType":"application","rowBoundaries":jurisdiction_boundary()}]});
    source["accessProfiles"]["file-reader"] = json!({"principalClaim":"sub",
        "requiredScopes":["application:files"],"requiredPurposes":["registry-administration"],
        "permissions":{"proposals":[files.clone()]}});
    source["accessProfiles"]["file-record-reader"] = json!({"principalClaim":"sub",
        "requiredScopes":["application:file-records"],"requiredPurposes":["registry-administration"],
        "permissions":{"records":[{"recordType":"application","operations":["get"],
            "readableFields":["name"],"rowBoundaries":jurisdiction_boundary()}],
            "proposals":[files]}});
    source
}

async fn proposal_file(
    fixture: &client_http::ClientFixture,
    claims: VerifiedRequestClaims,
    proposal: &registry_breg_client::BRegProposal,
    profile: &str,
) -> Exchange {
    send(
        fixture,
        claims,
        Request::builder()
            .method("GET")
            .uri(format!(
                "/v1/proposals/{}/attachments/support?submissionVersion=1&accessProfile={profile}",
                proposal.id()
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

fn assert_proposal_file(response: &Exchange) {
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    assert_eq!(response.body, FILE_CANARY);
}

async fn proposal_read_entries(
    fixture: &client_http::ClientFixture,
    record: Uuid,
) -> Vec<(String, String)> {
    fixture
        .database
        .admin
        .query(
            "SELECT requester, operation_id FROM registry_internal.registry_subject_access_log
              WHERE entity_id = 'application' AND record_id = $1
                AND operation_id LIKE 'proposals.%' ORDER BY accessed_at, event_id",
            &[&record],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

async fn set_access_log_insert(fixture: &client_http::ClientFixture, granted: bool) {
    let statement = if granted {
        "GRANT INSERT ON registry_internal.registry_subject_access_log TO"
    } else {
        "REVOKE INSERT ON registry_internal.registry_subject_access_log FROM"
    };
    fixture
        .database
        .admin
        .batch_execute(&format!(
            "{statement} \"{}\"",
            fixture.database.runtime_role.as_str()
        ))
        .await
        .unwrap();
}

/// A file the caller attached stays under the Proposal grant alone. Anyone
/// else's file is a read of the target Record: it needs the caller's Record
/// Get grant and writes a subject access entry, and a failed entry refuses
/// the download whole. An erased file is nobody's and has no bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_file_is_a_read_of_its_target_unless_the_caller_attached_it() {
    let fixture = client_http::ClientFixture::start(
        compile(proposal_file_source()).unwrap(),
        clerk("zone-a"),
    )
    .await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let target = register(&fixture, programme, "file-target", EVIDENCE).await;
    let submitted = submit_proposal(
        &fixture,
        "rename",
        json!({"target":target.to_string(),"value":"Renamed applicant"}),
        &[("support", FILE_CANARY)],
        "file-read",
    )
    .await;
    let author = || claims("clerk", "zone-a", "application:files");
    let colleague = || claims("colleague", "zone-a", "application:files");
    let colleague_reader = || claims("colleague", "zone-a", "application:file-records");

    // The uploader needs no Record grant, and the download is no Record read.
    assert_proposal_file(&proposal_file(&fixture, author(), &submitted, "file-reader").await);
    assert!(proposal_read_entries(&fixture, target).await.is_empty());

    // Someone else with the same Proposal grant but no Record grant is refused.
    let refused = proposal_file(&fixture, colleague(), &submitted, "file-reader").await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    assert_eq!(refused.code(), "resource.not-found");
    assert!(!String::from_utf8_lossy(&refused.body).contains("record-file-canary"));
    assert!(proposal_read_entries(&fixture, target).await.is_empty());

    // With a Record grant the download succeeds as a logged read of the target.
    assert_proposal_file(
        &proposal_file(
            &fixture,
            colleague_reader(),
            &submitted,
            "file-record-reader",
        )
        .await,
    );
    assert_eq!(
        proposal_read_entries(&fixture, target).await,
        vec![("colleague".to_owned(), "proposals.rename.get".to_owned())]
    );

    // A failed entry refuses the read whole; the uploader's own file needs none.
    set_access_log_insert(&fixture, false).await;
    let unlogged = proposal_file(
        &fixture,
        colleague_reader(),
        &submitted,
        "file-record-reader",
    )
    .await;
    assert_eq!(unlogged.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!String::from_utf8_lossy(&unlogged.body).contains("record-file-canary"));
    assert_proposal_file(&proposal_file(&fixture, author(), &submitted, "file-reader").await);
    set_access_log_insert(&fixture, true).await;
    assert_eq!(proposal_read_entries(&fixture, target).await.len(), 1);

    // Erasure clears the attribution and the bytes: the file is no one's own
    // and no Record grant restores it.
    let applied = apply_proposal(&fixture, &submitted, "file-read")
        .await
        .unwrap();
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_eq!(erase_proposal(&fixture, "rename", &submitted).await, 1);
    let actors = fixture
        .database
        .admin
        .query_one(
            "SELECT uploaded_by, uploaded_by_stated_actor
               FROM registry_internal.registry_proposal_attachments WHERE proposal_id = $1",
            &[&Uuid::parse_str(submitted.id()).unwrap()],
        )
        .await
        .unwrap();
    assert!(actors.get::<_, Option<String>>(0).is_none());
    assert!(actors.get::<_, Option<String>>(1).is_none());
    for (caller, profile) in [
        (author(), "file-reader"),
        (colleague_reader(), "file-record-reader"),
    ] {
        let erased = proposal_file(&fixture, caller, &submitted, profile).await;
        assert_eq!(erased.status, StatusCode::NOT_FOUND, "{profile}");
    }
    assert_eq!(proposal_read_entries(&fixture, target).await.len(), 1);
    fixture.finish().await;
}

/// System application and its attachment promotion never take the
/// requester's Record read rule or write a subject access entry: a requester
/// whose profile holds no Get grant on the created Record type still has its
/// submitted Proposal applied by the built-in executor, file promoted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_application_promotes_a_file_without_the_requesters_record_read_grant() {
    let mut source = proposal_file_source();
    source["accessProfiles"]["clerk"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .retain(|grant| grant["recordType"] != "application");
    let fixture =
        client_http::ClientFixture::start(compile(source).unwrap(), clerk("zone-a")).await;
    let programme = insert_programme(&fixture, true, "zone-a").await;
    let submitted = submit_proposal(
        &fixture,
        "enrol",
        enrol_input(programme, "Promoted applicant"),
        &[("document", EVIDENCE)],
        "enrol-without-read",
    )
    .await;
    assert_eq!(
        run_automatic(&fixture, &submitted).await,
        ("applied".to_owned(), None)
    );
    let record = *application_ids(&fixture, "Promoted applicant")
        .await
        .first()
        .expect("the applied Proposal created the record");
    assert_eq!(
        record_references(&fixture).await,
        BTreeSet::from([(record, "evidence".to_owned(), sha256_hex(EVIDENCE), 1)])
    );
    assert!(access_log_operations(&fixture, record).await.is_empty());
    fixture.finish().await;
}
