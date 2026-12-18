// SPDX-License-Identifier: Apache-2.0
//! The Proposal carry ledger. Activation writes a row for a submission on an
//! Action the successor leaves unchanged, and the runtime and the target
//! Record row policies accept that row in place of revision equality, only
//! while the activation that wrote it is active. Only the migration role
//! writes the ledger.
#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;
#[path = "support/proposal_activation.rs"]
#[allow(dead_code)]
mod proposal_activation;

use axum::http::StatusCode;
use registry_breg::api::{VerifiedClaimValue, VerifiedRequestClaims};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::model::CompiledActionInventory;
use registry_breg::postgres::ExpectedRegistryIdentity;
use registry_breg::CompiledRegistry;
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegProposal, BRegRecordFormat,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::error::SqlState;

/// A revision string an earlier compiler release could have produced for the
/// same Action model.
const EARLIER_REVISION: &str =
    "sha256:0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e";
/// The principal the engine applies automatic work as.
const SYSTEM_PRINCIPAL: &str = "urn:registrystack:breg:system:proposal-apply";
const LEDGER: &str = "registry_internal.registry_proposal_activation_compatibility";

fn claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "author",
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap()
}

fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}

fn map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

const OPERATIONS: [&str; 9] = [
    "get", "list", "edit", "submit", "revise", "rebase", "retry", "cancel", "apply",
];

fn action(field: &str, automatic: bool) -> Value {
    json!({
        "execution":{"mode":"proposal","proposal":{
            "review":{"type":"none"},
            "application":if automatic {
                json!({"mode":"automatic","maximumAttempts":3})
            } else {
                json!({"mode":"manual"})
            },
            "retention":{"mode":"retain"}
        }},
        "inputs":[
            {"id":"target","type":"reference","target":"target","required":true,"classification":"internal"},
            {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"}
        ],
        "commitGuards":{"targets":[{"input":"target","revision":"unchanged"}]},
        "plan":{"type":"fixed","effects":[{
            "id":field,
            "target":{"fromInput":"target"},
            "operation":"patch",
            "set":{field:{"fromInput":"value"}}
        }]}
    })
}

fn proposal_grant(action: &str) -> Value {
    json!({
        "action":action,
        "operations":OPERATIONS,
        "party":"owner","readableInputs":["target","value"],
        "targets":[{
            "recordType":"target",
            "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
        }]
    })
}

/// Two Proposal Actions over one Record type, so one activation can leave
/// `correct-name` unchanged while it changes `correct-note`. With
/// `automatic`, the engine applies `correct-name` under its system grant.
fn registry_source(automatic: bool) -> Value {
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"proposal-carry-ledger",
            "version":"1",
            "defaultLanguage":"en",
            "canonicalBaseIri":"https://proposal-carry.example.test"
        },
        "datasets":{"directory": {}},
        "recordTypes":{"target": {
            "primaryDataset":"directory",
            "route":"targets",
            "mutationMode":"mutable",
            "mutationPolicy":{"patch":"proposal-required"},
            "fields":[
                {"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                {"id":"note","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}
            ]
        }},
        "actions":{
            "correct-name": action("name", automatic),
            "correct-note": action("note", false)
        },
        "accessProfiles":{"clerk": {
            "default":true,
            "principalClaim":"sub",
            "requiredScopes":["proposal:manage"],
            "requiredPurposes":["registry-administration"],
            "permissions":{
                "records":[{
                    "recordType":"target",
                    "operations":["create","get","list"],
                    "readableFields":["name","note","jurisdiction"],
                    "writableFields":["name","note","jurisdiction"],
                    "rowBoundaries":boundary
                }],
                "actions":[
                    {"action":"correct-name","operations":["start"],"targets":[{"recordType":"target","rowBoundaries":boundary}]},
                    {"action":"correct-note","operations":["start"],"targets":[{"recordType":"target","rowBoundaries":boundary}]}
                ],
                "proposals":[proposal_grant("correct-name"), proposal_grant("correct-note")]
            }
        }}
    })
}

fn compile(source: &Value) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).expect("carry fixture compiles")
}

fn revision(registry: &CompiledRegistry, action: &str) -> String {
    registry
        .actions()
        .actions
        .iter()
        .find(|candidate| candidate.id == action)
        .expect("the Action is compiled")
        .definition_revision
        .clone()
}

/// A permission-only successor: no profile may Rebase any more, and no
/// Action model changes.
fn permission_only(source: &Value) -> Value {
    let mut candidate = source.clone();
    for grant in candidate["accessProfiles"]["clerk"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
    {
        grant["operations"]
            .as_array_mut()
            .unwrap()
            .retain(|operation| operation != "rebase");
    }
    candidate
}

/// Rename the Action's plan effect, which changes its definition revision.
fn changed_action(source: &Value, action: &str) -> Value {
    let mut candidate = source.clone();
    let effect = &mut candidate["actions"][action]["plan"]["effects"][0]["id"];
    *effect = json!(format!("{}-changed", effect.as_str().unwrap()));
    candidate
}

fn assert_same_revisions(original: &CompiledRegistry, candidate: &CompiledRegistry) {
    for action in ["correct-name", "correct-note"] {
        assert_eq!(
            revision(original, action),
            revision(candidate, action),
            "a permission-only successor keeps {action}"
        );
    }
}

/// Seal `actions` in the published archive under the earlier release's
/// revision string.
fn archive_earlier(actions: &'static [&'static str]) -> impl FnOnce(&mut CompiledActionInventory) {
    move |inventory| {
        for action in &mut inventory.actions {
            if actions.contains(&action.id.as_str()) {
                action.definition_revision = EARLIER_REVISION.into();
            }
        }
    }
}

async fn create_target(http: &client_http::ClientHttp, name: &str) -> String {
    let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.target.create", "clerk")
        .unwrap()
    else {
        panic!("target create route must be direct");
    };
    http.client
        .create_record(
            &create,
            &BRegCreateRequest::new(map(json!({
                "name":"Before",
                "note":"Before",
                "jurisdiction":"zone-a"
            })))
            .unwrap(),
            &key(&format!("{name}-record")),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id
        .to_string()
}

async fn start(
    http: &client_http::ClientHttp,
    action_id: &str,
    record: &str,
    name: &str,
) -> BRegProposal {
    let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
    let action = metadata.value.select_action(action_id, "clerk").unwrap();
    let input = BRegActionInvocationRequest::new(
        &action,
        map(json!({"target":record,"value":"After"})),
        None,
    )
    .unwrap();
    http.client
        .start_proposal(&action, &input, &key(&format!("{name}-start")))
        .await
        .unwrap()
        .value
}

async fn submit(http: &client_http::ClientHttp, draft: &BRegProposal, name: &str) -> BRegProposal {
    let submit = http
        .client
        .prepare_proposal(draft, "submit", json!({}), &key(&format!("{name}-submit")))
        .unwrap();
    http.client.execute_proposal(&submit).await.unwrap().value
}

/// A target Record and a Proposal submitted on it.
async fn submitted(
    http: &client_http::ClientHttp,
    action_id: &str,
    name: &str,
) -> (String, BRegProposal) {
    let record = create_target(http, name).await;
    let draft = start(http, action_id, &record, name).await;
    let submitted = submit(http, &draft, name).await;
    (record, submitted)
}

struct ActiveReady;

impl registry_breg::api::ReadinessProbe for ActiveReady {
    fn is_ready(&self) -> registry_breg::api::ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn successor_mutations(
    fixture: &client_http::ClientFixture,
    registry: Arc<CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
) -> registry_breg::postgres::PostgresRecordMutationService {
    audited_mutations(fixture, registry, identity, audit())
}

fn audited_mutations(
    fixture: &client_http::ClientFixture,
    registry: Arc<CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
    audit: registry_breg::audit::RegistryAudit,
) -> registry_breg::postgres::PostgresRecordMutationService {
    use registry_breg::postgres::{PostgresRecordMutationService, RegistryLockKey};
    PostgresRecordMutationService::new(
        fixture.pool.clone(),
        registry.clone(),
        identity,
        "proposal-carry-ledger-test",
        RegistryLockKey::derive(registry.registry_id()).unwrap(),
        Duration::from_secs(2),
        audit,
    )
}

fn audit() -> registry_breg::audit::RegistryAudit {
    capturing_audit().0
}

fn capturing_audit() -> (
    registry_breg::audit::RegistryAudit,
    registry_breg::audit::test_support::AuditCapture,
) {
    registry_breg::audit::test_support::capturing(
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x61; 32].into())
            .unwrap(),
    )
}

/// The HTTP service of a successor activation over the fixture database.
fn successor_service(
    fixture: &client_http::ClientFixture,
    registry: &CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
) -> Arc<registry_breg::api::HttpService> {
    successor_service_with(fixture, registry, identity, |mutations| mutations)
}

/// The HTTP service of an activation over the fixture database, its
/// mutation service shaped by `configure`.
fn successor_service_with(
    fixture: &client_http::ClientFixture,
    registry: &CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    configure: impl FnOnce(
        registry_breg::postgres::PostgresRecordMutationService,
    ) -> registry_breg::postgres::PostgresRecordMutationService,
) -> Arc<registry_breg::api::HttpService> {
    use registry_breg::api::{HttpService, ReadRuntimeIdentity};
    use registry_breg::postgres::{PostgresRecordReadService, RegistryLockKey};

    let registry = Arc::new(registry.clone());
    let cursors = Arc::new(
        registry_breg::cursor::CursorCodec::new(
            zeroize::Zeroizing::new(vec![0x62; 32]),
            Duration::from_secs(300),
        )
        .unwrap(),
    );
    let records = PostgresRecordReadService::new(
        fixture.pool.clone(),
        registry.clone(),
        identity.clone(),
        RegistryLockKey::derive(registry.registry_id()).unwrap(),
        Duration::from_secs(2),
        audit(),
        cursors.clone(),
    );
    let mutations = configure(successor_mutations(
        fixture,
        registry.clone(),
        identity.clone(),
    ));
    Arc::new(
        HttpService::new(
            registry,
            ReadRuntimeIdentity {
                package_revision: identity.activation_id.clone(),
                schema_fingerprint: identity.schema_fingerprint.clone(),
            },
            Arc::new(records),
            Arc::new(ActiveReady),
            cursors,
        )
        .with_postgres_mutations(Arc::new(mutations)),
    )
}

struct NoToken;

#[async_trait::async_trait]
impl registry_platform_httputil::TokenProvider for NoToken {
    async fn bearer_token(
        &self,
    ) -> Result<registry_platform_httputil::BearerToken, registry_platform_httputil::TokenError>
    {
        Err(registry_platform_httputil::TokenError::Unavailable)
    }
}

/// A Review that is never decided: submissions stay pending.
struct UndecidedReview;

#[async_trait::async_trait]
impl registry_breg::review_store::ReviewResultSource for UndecidedReview {
    async fn approved_evidence(
        &self,
        _authority: &str,
        _accepted: &registry_review_client::ReviewRequestAccepted,
    ) -> Result<
        registry_breg::review_integration::AcceptedReviewEvidence,
        registry_breg::mutation::MutationError,
    > {
        Err(registry_breg::mutation::MutationError::Unavailable)
    }
}

/// Bind the local Review authority, whose result never arrives.
fn with_undecided_review(
    mutations: registry_breg::postgres::PostgresRecordMutationService,
) -> registry_breg::postgres::PostgresRecordMutationService {
    use registry_breg::review_store::{ReviewAuthorityClient, ReviewAuthorityRegistry};
    let client = registry_review_client::ReviewClient::new(
        registry_review_client::ReviewClientConfig::new_without_peer_policy(
            "http://127.0.0.1:9/".parse().unwrap(),
        ),
    )
    .unwrap();
    let authority = Arc::new(
        ReviewAuthorityClient::new(
            "local-review".into(),
            client,
            Arc::new(NoToken),
            "producer".into(),
            "proposal-producer".into(),
            7,
            None,
            None,
        )
        .unwrap(),
    );
    mutations.with_proposal_review_substitute_for_test(
        Arc::new(
            ReviewAuthorityRegistry::new(BTreeMap::from([("local-review".into(), authority)]))
                .unwrap(),
        ),
        Arc::new(UndecidedReview),
    )
}

/// Send one request through the real router as the clerk.
async fn clerk_request(
    service: Arc<registry_breg::api::HttpService>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    use tower::ServiceExt;
    let mut request = axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = registry_breg::api::router(service)
        .layer(axum::Extension(claims()))
        .oneshot(
            request
                .body(body.map_or_else(axum::body::Body::empty, |body| {
                    axum::body::Body::from(serde_json::to_vec(&body).unwrap())
                }))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 22)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, value)
}

/// Get the Proposal, then send Apply on what Get observed, through the real
/// route. The client offers no Apply link on a blocked Proposal, so the route
/// is called directly. Answers the Apply status and body.
async fn http_apply(
    service: Arc<registry_breg::api::HttpService>,
    id: &str,
    idempotency: &str,
) -> (StatusCode, Value) {
    let path = format!("/v1/proposals/{id}");
    let (status, headers, observed) = clerk_request(service.clone(), "GET", &path, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{observed}");
    let etag = headers["etag"].to_str().unwrap().to_owned();
    let (status, _, answer) = clerk_request(
        service,
        "POST",
        &format!("{path}/apply"),
        &[("if-match", &etag), ("idempotency-key", idempotency)],
        Some(json!({
            "submissionVersion": observed["submissionVersion"],
            "effectDigest": observed["effectDigest"],
        })),
    )
    .await;
    (status, answer)
}

fn assert_refused(status: StatusCode, answer: &Value, why: &str) {
    assert_eq!(
        (status, answer["code"].clone()),
        (
            StatusCode::PRECONDITION_FAILED,
            json!("precondition.failed")
        ),
        "{why}: {answer}"
    );
}

fn effect_digest(snapshot: &Value, id: uuid::Uuid, action_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let key = registry_breg::proposal_workflow::ProposalKey::new(
        registry_breg::proposal_workflow::EntityId::new(action_id).unwrap(),
        registry_breg::proposal_workflow::RecordId::new(id.to_string()).unwrap(),
    );
    let mut digest_input = json!({"schema":"breg.proposal/v1","inputs":snapshot["inputs"],
        "inputTargets":snapshot["inputTargets"],"proposal":key,
        "submissionVersion":snapshot["submissionVersion"],"inputRevision":snapshot["inputRevision"],
        "contractFingerprint":snapshot["contractFingerprint"],"originatingPackage":snapshot["originatingPackage"],
        "review":snapshot["reviewRequirement"],"application":snapshot["applicationPolicy"],
        "systemGrantRevision":snapshot["systemGrantRevision"],"planningBinding":snapshot["planningBinding"],
        "effects":snapshot["effects"]});
    for member in ["applicationPreconditions", "attachments"] {
        if let Some(value) = snapshot.get(member) {
            digest_input[member] = value.clone();
        }
    }
    let bytes = registry_platform_canonical_json::canonicalize_json(&digest_input).unwrap();
    let digest = format!(
        "sha256:{}",
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let mut restored = snapshot.clone();
    restored["effectDigest"] = json!(digest);
    let frozen: registry_breg::proposal_workflow::ProposalSnapshot =
        serde_json::from_value(restored).unwrap();
    frozen
        .verify_digest(&key)
        .expect("the rewritten snapshot restores as the runtime restores it");
    digest
}

/// Rewrite one Proposal as an earlier compiler release would have stored it:
/// the same input and effects under another Action revision string. A
/// submission's snapshot names that revision, so its effect digest, and the
/// digest its automatic job binds, are recomputed the way the runtime
/// restores them.
async fn freeze_under(fixture: &client_http::ClientFixture, id: &str, revision: &str) {
    let id = uuid::Uuid::parse_str(id).unwrap();
    let admin = &fixture.database.admin;
    let row = admin
        .query_opt(
            "SELECT s.action_id,p.snapshot FROM registry_internal.registry_proposal_state s
               JOIN registry_internal.registry_proposal_submissions p
                 USING(action_id,proposal_id,submission_version)
              WHERE s.proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    if let Some(row) = row {
        let action_id: String = row.get(0);
        let mut snapshot: Value = row.get(1);
        snapshot["contractFingerprint"] = json!(revision);
        let digest = effect_digest(&snapshot, id, &action_id);
        snapshot["effectDigest"] = json!(digest);
        admin
            .execute(
                "UPDATE registry_internal.registry_proposal_submissions
                    SET contract_fingerprint=$2,effect_digest=$3,snapshot=$4
                  WHERE proposal_id=$1",
                &[&id, &revision, &digest, &snapshot],
            )
            .await
            .unwrap();
        admin
            .execute(
                "UPDATE registry_internal.registry_proposal_application_jobs
                    SET proposal_digest=$2 WHERE proposal_id=$1",
                &[&id, &digest],
            )
            .await
            .unwrap();
    }
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_idempotency_links
                SET action_revision=$2 WHERE proposal_id=$1",
            &[&id, &revision],
        )
        .await
        .unwrap();
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET action_revision=$2
              WHERE proposal_id=$1",
            &[&id, &revision],
        )
        .await
        .unwrap();
}

async fn stored_state(
    fixture: &client_http::ClientFixture,
    id: &str,
) -> (String, String, Option<String>) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT state,action_revision,blocked_reason
               FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(id).unwrap()],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

async fn set_blocked(fixture: &client_http::ClientFixture, id: &str, reason: Option<&str>) {
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET blocked_reason=$2
              WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(id).unwrap(), &reason],
        )
        .await
        .unwrap();
}

/// Carry rows that name this Proposal for one activation.
async fn carry_rows(fixture: &client_http::ClientFixture, id: &str, activation: &str) -> i64 {
    fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT count(*) FROM {LEDGER} WHERE proposal_id=$1 AND activation_id::text=$2"
            ),
            &[&uuid::Uuid::parse_str(id).unwrap(), &activation],
        )
        .await
        .unwrap()
        .get(0)
}

/// Carry rows that name this Proposal for any activation.
async fn all_carry_rows(fixture: &client_http::ClientFixture, id: &str) -> i64 {
    fixture
        .database
        .admin
        .query_one(
            &format!("SELECT count(*) FROM {LEDGER} WHERE proposal_id=$1"),
            &[&uuid::Uuid::parse_str(id).unwrap()],
        )
        .await
        .unwrap()
        .get(0)
}

/// Every ledger row, as the administrator reads it.
async fn ledger(fixture: &client_http::ClientFixture) -> Vec<String> {
    fixture
        .database
        .admin
        .query(
            &format!("SELECT to_jsonb(c)::text FROM {LEDGER} c ORDER BY 1"),
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect()
}

/// Every submitted Proposal is frozen under its Action's current revision,
/// carried by the active activation, or blocked. Run after each activation.
async fn assert_every_submission_is_current_carried_or_blocked(
    fixture: &client_http::ClientFixture,
    registry: &CompiledRegistry,
    active: &ExpectedRegistryIdentity,
) {
    let (actions, revisions): (Vec<String>, Vec<String>) = registry
        .actions()
        .actions
        .iter()
        .map(|action| (action.id.clone(), action.definition_revision.clone()))
        .unzip();
    let escaped = fixture
        .database
        .admin
        .query(
            "SELECT s.proposal_id FROM registry_internal.registry_proposal_state s
               LEFT JOIN unnest($1::text[],$2::text[]) AS current(action_id,revision)
                 ON current.action_id=s.action_id
              WHERE s.state='submitted'
                AND NOT (s.action_revision IS NOT DISTINCT FROM current.revision
                  OR s.blocked_reason IS NOT NULL
                  OR EXISTS (
                    SELECT 1 FROM registry_internal.registry_proposal_activation_compatibility c
                     WHERE c.action_id=s.action_id AND c.proposal_id=s.proposal_id
                       AND c.submission_version=s.submission_version
                       AND c.frozen_action_revision=s.action_revision
                       AND c.current_action_revision=current.revision
                       AND c.candidate_package_digest=$3 AND c.activation_id::text=$4))",
            &[
                &actions,
                &revisions,
                &active.package_digest,
                &active.activation_id,
            ],
        )
        .await
        .unwrap();
    assert!(
        escaped.is_empty(),
        "submissions neither current, carried by the active activation, nor blocked: {:?}",
        escaped
            .iter()
            .map(|row| row.get::<_, uuid::Uuid>(0))
            .collect::<Vec<_>>()
    );
}

/// What a frozen submission binds, read the way the runtime builds an
/// application context for it.
struct Frozen {
    action_id: String,
    proposal_id: uuid::Uuid,
    submission_version: i64,
    effect_digest: String,
    action_revision: String,
    system_grant_revision: Option<String>,
    record: String,
}

async fn frozen(fixture: &client_http::ClientFixture, id: &str, record: &str) -> Frozen {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT s.action_id,s.submission_version,p.effect_digest,s.action_revision,
                    p.snapshot->>'systemGrantRevision'
               FROM registry_internal.registry_proposal_state s
               JOIN registry_internal.registry_proposal_submissions p
                 USING(action_id,proposal_id,submission_version)
              WHERE s.proposal_id=$1",
            &[&uuid::Uuid::parse_str(id).unwrap()],
        )
        .await
        .unwrap();
    Frozen {
        action_id: row.get(0),
        proposal_id: uuid::Uuid::parse_str(id).unwrap(),
        submission_version: row.get(1),
        effect_digest: row.get(2),
        action_revision: row.get(3),
        system_grant_revision: row.get(4),
        record: record.to_owned(),
    }
}

/// How many target rows a runtime-role session reads when it installs only
/// `settings` and, when given, a Proposal target context.
async fn runtime_reads(
    fixture: &client_http::ClientFixture,
    registry: &CompiledRegistry,
    settings: &[(&str, &str)],
    context: Option<&Value>,
    record: &str,
) -> i64 {
    let (mut runtime, task) = connect_runtime(fixture).await;
    let tx = runtime.transaction().await.unwrap();
    for (name, value) in settings {
        tx.execute("SELECT set_config($1,$2,true)", &[name, value])
            .await
            .unwrap();
    }
    if let Some(context) = context {
        let canonical = String::from_utf8(
            registry_platform_canonical_json::canonicalize_json(context).unwrap(),
        )
        .unwrap();
        tx.execute(
            "SELECT set_config('registry.proposal_target_context',$1,true)",
            &[&canonical],
        )
        .await
        .unwrap();
    }
    let table = &registry.entities()["target"].physical_table;
    let count = tx
        .query_one(
            &format!("SELECT count(*) FROM registry_data.\"{table}\" WHERE record_id=$1"),
            &[&uuid::Uuid::parse_str(record).unwrap()],
        )
        .await
        .unwrap()
        .get(0);
    tx.rollback().await.unwrap();
    drop(runtime);
    task.abort();
    count
}

async fn connect_runtime(
    fixture: &client_http::ClientFixture,
) -> (tokio_postgres::Client, tokio::task::JoinHandle<()>) {
    let (client, connection) = fixture
        .database
        .runtime_raw_config()
        .connect(tokio_postgres::NoTls)
        .await
        .expect("the runtime role connects");
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    (client, task)
}

/// The application context the runtime installs when the clerk applies the
/// frozen submission under `registry`: a caller Apply, read phase.
fn caller_context(registry: &CompiledRegistry, frozen: &Frozen) -> Value {
    json!({
        "version":1,"actionId":frozen.action_id,
        "actionRevision":revision(registry, &frozen.action_id),
        "actorKind":"caller","systemGrantRevision":null,
        "frozenActionRevision":frozen.action_revision,
        "frozenSystemGrantRevision":null,"frozenSubmissionDigest":null,
        "proposalId":frozen.proposal_id,"submissionVersion":frozen.submission_version,
        "expectedRevision":null,"effectDigest":frozen.effect_digest,
        "authorityOperation":"apply","phase":"application",
        "targetEntityId":"target","targetRecordId":frozen.record,"operation":"get",
        "selectedAccessProfile":"clerk","party":"owner",
        "principal":"author","purpose":"registry-administration",
        "rowBoundaries":[{"field":"jurisdiction","operator":"equals","values":["zone-a"]}],
        "fields":["name"],
    })
}

/// Target rows the clerk's application read policy admits for the frozen
/// submission under `registry`, through a runtime-role SQL session.
async fn caller_reads(
    fixture: &client_http::ClientFixture,
    registry: &CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    frozen: &Frozen,
) -> i64 {
    runtime_reads(
        fixture,
        registry,
        &[
            ("registry.principal", "author"),
            ("registry.access_profile", "clerk"),
            ("registry.purpose", "registry-administration"),
            ("registry.active_package_revision", &identity.activation_id),
        ],
        Some(&caller_context(registry, frozen)),
        &frozen.record,
    )
    .await
}

/// Target rows the system Apply read policy admits for the frozen
/// submission under `registry`, whose system grant revision is `grant`.
async fn system_reads(
    fixture: &client_http::ClientFixture,
    registry: &CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    frozen: &Frozen,
    grant: &str,
) -> i64 {
    let context = json!({
        "version":1,"actionId":frozen.action_id,
        "actionRevision":revision(registry, &frozen.action_id),
        "actorKind":"system","systemGrantRevision":grant,
        "frozenActionRevision":frozen.action_revision,
        "frozenSystemGrantRevision":frozen.system_grant_revision,
        "frozenSubmissionDigest":frozen.effect_digest,
        "proposalId":frozen.proposal_id,"submissionVersion":frozen.submission_version,
        "expectedRevision":null,"effectDigest":frozen.effect_digest,
        "authorityOperation":"apply","phase":"application",
        "targetEntityId":"target","targetRecordId":frozen.record,"operation":"get",
        "selectedAccessProfile":"system-proposal-apply","party":null,
        "principal":SYSTEM_PRINCIPAL,"purpose":null,
        "rowBoundaries":[],"fields":[],
    });
    runtime_reads(
        fixture,
        registry,
        &[
            ("registry.principal", SYSTEM_PRINCIPAL),
            ("registry.access_profile", "system-proposal-apply"),
            ("registry.active_package_revision", &identity.activation_id),
        ],
        Some(&context),
        &frozen.record,
    )
    .await
}

fn system_grant_revision(registry: &CompiledRegistry, action: &str) -> String {
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|candidate| candidate.id == action)
        .unwrap();
    let registry_breg::model::CompiledActionExecution::Proposal { proposal } = &action.execution
    else {
        panic!("a Proposal Action");
    };
    proposal
        .system_apply_grant
        .as_ref()
        .expect("automatic application holds a system apply grant")
        .revision
        .clone()
}

/// A submission on `correct-name` carried from an earlier release's revision
/// string at A2, then left behind by A3, which changes `correct-name`.
struct StaleCarry {
    fixture: client_http::ClientFixture,
    record: String,
    id: String,
    a2_source: Value,
    a2_package: registry_breg::package::VerifiedPackage,
    a2: ExpectedRegistryIdentity,
    a3_package: registry_breg::package::VerifiedPackage,
    a3: ExpectedRegistryIdentity,
    a3_published: proposal_activation::PublishedPackage,
}

async fn stale_carry() -> StaleCarry {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        archive_earlier(&["correct-name"]),
    )
    .await;
    let (record, submitted) = submitted(&fixture.http, "correct-name", "stale").await;
    freeze_under(&fixture, submitted.id(), EARLIER_REVISION).await;
    let a2_source = permission_only(&source);
    assert_same_revisions(&fixture.registry, &compile(&a2_source));
    let (a2_package, a2) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &a2_source,
    )
    .await;
    assert_eq!(
        carry_rows(&fixture, submitted.id(), &a2.activation_id).await,
        1,
        "A2 carries the submission frozen under the archived revision"
    );
    assert_eq!(stored_state(&fixture, submitted.id()).await.2, None);
    let observed = frozen(&fixture, submitted.id(), &record).await;
    assert_eq!(
        caller_reads(&fixture, a2_package.registry(), &a2, &observed).await,
        1,
        "under A2 the carry row admits the target to the clerk's Apply"
    );

    let a3_source = changed_action(&a2_source, "correct-name");
    let (a3_package, a3, a3_published) =
        proposal_activation::activate_published(&fixture, a2_package.registry(), &a2, &a3_source)
            .await;
    assert_ne!(
        revision(a3_package.registry(), "correct-name"),
        revision(a2_package.registry(), "correct-name")
    );
    StaleCarry {
        fixture,
        record,
        id: submitted.id().to_owned(),
        a2_source,
        a2_package,
        a2,
        a3_package,
        a3,
        a3_published,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carry_row_of_a_replaced_activation_admits_nothing_once_the_action_changes() {
    let StaleCarry {
        fixture,
        record,
        id,
        a2_package,
        a2,
        a3_package,
        a3,
        ..
    } = stale_carry().await;
    assert_eq!(
        stored_state(&fixture, &id).await,
        (
            "submitted".to_owned(),
            EARLIER_REVISION.to_owned(),
            Some("package-changed".to_owned())
        ),
        "A3 changes the Action, so it blocks the submission A2 carried"
    );
    assert_eq!(
        carry_rows(&fixture, &id, &a2.activation_id).await,
        1,
        "the A2 ledger row still exists"
    );
    assert_eq!(carry_rows(&fixture, &id, &a3.activation_id).await, 0);
    assert_every_submission_is_current_carried_or_blocked(&fixture, a3_package.registry(), &a3)
        .await;

    let service = successor_service(&fixture, a3_package.registry(), &a3);
    let (status, answer) = http_apply(service, &id, "stale-apply").await;
    assert_refused(status, &answer, "Apply of a stale carry is refused");

    let observed = frozen(&fixture, &id, &record).await;
    assert_eq!(
        caller_reads(&fixture, a3_package.registry(), &a3, &observed).await,
        0,
        "a well-formed context for the blocked submission reads no target"
    );
    // Lift the block, so only the A2 row could still admit the target.
    set_blocked(&fixture, &id, None).await;
    assert_eq!(
        caller_reads(&fixture, a3_package.registry(), &a3, &observed).await,
        0,
        "the A2 row names an activation that is no longer active"
    );
    assert_eq!(
        caller_reads(&fixture, a2_package.registry(), &a3, &observed).await,
        0,
        "the A2 Action revision names no policy of the active package"
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restoring_the_carried_action_over_the_verified_predecessor_keeps_the_block() {
    let StaleCarry {
        fixture,
        id,
        a2_source,
        a2_package,
        a3_package,
        a3,
        a3_published,
        ..
    } = stale_carry().await;
    let (a4_package, a4) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        a3_package.registry(),
        &a3,
        &a3_published.predecessor(),
        &a2_source,
    )
    .await;
    assert_eq!(
        revision(a4_package.registry(), "correct-name"),
        revision(a2_package.registry(), "correct-name"),
        "A4 restores the Action A2 carried the submission under"
    );
    assert_eq!(
        carry_rows(&fixture, &id, &a4.activation_id).await,
        0,
        "A4 writes no carry row for the blocked submission"
    );
    assert_eq!(
        all_carry_rows(&fixture, &id).await,
        1,
        "only the A2 row exists"
    );
    assert_eq!(
        stored_state(&fixture, &id).await,
        (
            "submitted".to_owned(),
            EARLIER_REVISION.to_owned(),
            Some("package-changed".to_owned())
        ),
        "the package block survives the restoring activation"
    );
    assert_every_submission_is_current_carried_or_blocked(&fixture, a4_package.registry(), &a4)
        .await;
    let service = successor_service(&fixture, a4_package.registry(), &a4);
    let (status, answer) = http_apply(service, &id, "restored-apply").await;
    assert_refused(status, &answer, "Apply stays refused after the restore");
    fixture.finish().await;
}

/// Try each write on the ledger as the runtime role: every one is refused
/// with a permission error, and the ledger is unchanged.
async fn assert_runtime_cannot_write_the_ledger(fixture: &client_http::ClientFixture, id: &str) {
    let before = ledger(fixture).await;
    assert!(!before.is_empty(), "the ledger holds a row to write over");
    let (runtime, task) = connect_runtime(fixture).await;
    let id = uuid::Uuid::parse_str(id).unwrap();
    for (label, statement) in [
        (
            "INSERT",
            format!(
                "INSERT INTO {LEDGER} SELECT action_id,proposal_id,submission_version,effect_digest,
                     frozen_action_revision,frozen_system_grant_revision,current_action_revision,
                     current_system_grant_revision,expected_policy,accepted_binding,closure_digest,
                     from_package_digest,candidate_package_digest,gen_random_uuid(),
                     proof_observed_at,proof_valid_until
                   FROM {LEDGER} WHERE proposal_id='{id}'"
            ),
        ),
        (
            "UPDATE",
            format!("UPDATE {LEDGER} SET current_action_revision='{EARLIER_REVISION}'"),
        ),
        ("DELETE", format!("DELETE FROM {LEDGER}")),
        ("TRUNCATE", format!("TRUNCATE {LEDGER}")),
    ] {
        let error = runtime
            .batch_execute(&statement)
            .await
            .expect_err(&format!("the runtime role may not {label} the ledger"));
        assert_eq!(
            error.code(),
            Some(&SqlState::INSUFFICIENT_PRIVILEGE),
            "{label} is refused for privilege: {error}"
        );
    }
    drop(runtime);
    task.abort();
    assert_eq!(ledger(fixture).await, before, "the ledger is unchanged");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runtime_role_cannot_write_the_ledger_or_carry_by_context_alone() {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        archive_earlier(&["correct-name"]),
    )
    .await;
    let (carried_record, carried) = submitted(&fixture.http, "correct-name", "carried").await;
    freeze_under(&fixture, carried.id(), EARLIER_REVISION).await;
    let (uncarried_record, uncarried) = submitted(&fixture.http, "correct-name", "uncarried").await;
    let (package, a2) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &permission_only(&source),
    )
    .await;
    assert_eq!(
        carry_rows(&fixture, carried.id(), &a2.activation_id).await,
        1
    );
    // Move the second submission off the current revision after activation:
    // no activation carried it and nothing blocked it.
    freeze_under(&fixture, uncarried.id(), EARLIER_REVISION).await;
    assert_eq!(all_carry_rows(&fixture, uncarried.id()).await, 0);
    assert_eq!(stored_state(&fixture, uncarried.id()).await.2, None);

    assert_runtime_cannot_write_the_ledger(&fixture, carried.id()).await;
    let reactivated =
        proposal_activation::reactivate_for_role_change(&fixture, &package, &a2).await;
    assert_eq!(
        carry_rows(&fixture, carried.id(), &reactivated.activation_id).await,
        1,
        "the role change carries what A2 carried"
    );
    assert_runtime_cannot_write_the_ledger(&fixture, carried.id()).await;

    let carried = frozen(&fixture, carried.id(), &carried_record).await;
    let uncarried = frozen(&fixture, uncarried.id(), &uncarried_record).await;
    assert_eq!(carried.action_revision, uncarried.action_revision);
    assert_eq!(
        caller_reads(&fixture, package.registry(), &reactivated, &carried).await,
        1,
        "the same context construction admits a carried submission"
    );
    assert_eq!(
        caller_reads(&fixture, package.registry(), &reactivated, &uncarried).await,
        0,
        "a context alone, with no ledger row, carries nothing"
    );
    assert_eq!(
        runtime_reads(
            &fixture,
            package.registry(),
            &[
                ("registry.principal", "author"),
                ("registry.access_profile", "clerk"),
                ("registry.purpose", "registry-administration"),
            ],
            None,
            &carried.record,
        )
        .await,
        0,
        "without a Proposal context the session reads no target"
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_system_actor_applies_a_carried_submission_and_the_policy_binds_its_grant() {
    let source = registry_source(true);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        archive_earlier(&["correct-name"]),
    )
    .await;
    let (applied_record, applied) = submitted(&fixture.http, "correct-name", "system").await;
    let (tampered_record, tampered) = submitted(&fixture.http, "correct-name", "tampered").await;
    for id in [applied.id(), tampered.id()] {
        freeze_under(&fixture, id, EARLIER_REVISION).await;
    }
    let (package, a2) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &permission_only(&source),
    )
    .await;
    let registry = package.registry();
    let grant = system_grant_revision(registry, "correct-name");
    for id in [applied.id(), tampered.id()] {
        assert_eq!(carry_rows(&fixture, id, &a2.activation_id).await, 1);
    }

    // The row policy admits the system Apply of a carried submission only
    // while the row binds the grant revision the context names.
    let tampered = frozen(&fixture, tampered.id(), &tampered_record).await;
    assert_eq!(
        system_reads(&fixture, registry, &a2, &tampered, &grant).await,
        1,
        "the carry row admits the system Apply"
    );
    let changed_grant = "sha256:".to_owned() + &"f".repeat(64);
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                &format!(
                    "UPDATE {LEDGER} SET current_system_grant_revision=$2
                      WHERE proposal_id=$1 AND activation_id::text=$3"
                ),
                &[&tampered.proposal_id, &changed_grant, &a2.activation_id],
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        system_reads(&fixture, registry, &a2, &tampered, &grant).await,
        0,
        "a row whose grant revision differs from the context admits nothing"
    );

    let (audit, capture) = capturing_audit();
    let mutations = audited_mutations(&fixture, Arc::new(registry.clone()), a2.clone(), audit);
    while mutations
        .run_automatic_proposal_once_for_test()
        .await
        .expect("the engine worker runs")
    {}
    assert_eq!(
        stored_state(&fixture, applied.id()).await.0,
        "applied",
        "the worker claims and applies the carried submission"
    );
    let applications = capture
        .entries()
        .into_iter()
        .map(|mut entry| entry["record"].take())
        .filter(|record| record["authorityKind"].is_string())
        .collect::<Vec<_>>();
    assert!(
        !applications.is_empty()
            && applications
                .iter()
                .all(|record| record["authorityKind"] == "system"
                    && record["systemApplyGrantRevision"] == grant.as_str()),
        "the system actor, under the current grant, applied it: {applications:?}"
    );
    let name = |record: String| {
        let admin = &fixture.database.admin;
        let table = registry.entities()["target"].physical_table.clone();
        let column = registry.entities()["target"].fields["name"]
            .physical_name
            .clone();
        async move {
            admin
                .query_one(
                    &format!(
                        "SELECT \"{column}\" FROM registry_data.\"{table}\" WHERE record_id=$1"
                    ),
                    &[&uuid::Uuid::parse_str(&record).unwrap()],
                )
                .await
                .unwrap()
                .get::<_, String>(0)
        }
    };
    assert_eq!(name(applied_record).await, "After");
    assert_ne!(
        stored_state(&fixture, &tampered.proposal_id.to_string())
            .await
            .0,
        "applied",
        "the worker does not apply under a row that binds another grant"
    );
    assert_eq!(name(tampered.record.clone()).await, "Before");
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activation_relabels_only_unblocked_drafts_on_unchanged_actions() {
    let source = registry_source(false);
    let (fixture, published) =
        proposal_activation::start_over_published_package(&source, claims(), |_| {}).await;
    let draft = |action: &'static str, name: &'static str| {
        let http = &fixture.http;
        async move {
            let record = create_target(http, name).await;
            start(http, action, &record, name).await
        }
    };
    let relabelled = draft("correct-name", "relabelled").await;
    let blocked = draft("correct-name", "blocked").await;
    let changed = draft("correct-note", "changed").await;
    for id in [relabelled.id(), blocked.id()] {
        freeze_under(&fixture, id, EARLIER_REVISION).await;
    }
    set_blocked(&fixture, blocked.id(), Some("package-changed")).await;
    let original_note = revision(&fixture.registry, "correct-note");
    assert_eq!(stored_state(&fixture, changed.id()).await.1, original_note);

    let candidate = changed_action(&source, "correct-note");
    let (package, _) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &candidate,
    )
    .await;
    let registry = package.registry();
    assert_ne!(revision(registry, "correct-note"), original_note);
    assert_eq!(
        stored_state(&fixture, relabelled.id()).await,
        ("draft".to_owned(), revision(registry, "correct-name"), None),
        "an unblocked draft on the unchanged Action follows the candidate revision"
    );
    assert_eq!(
        stored_state(&fixture, blocked.id()).await,
        (
            "draft".to_owned(),
            EARLIER_REVISION.to_owned(),
            Some("package-changed".to_owned())
        ),
        "a blocked draft keeps its revision and its block"
    );
    assert_eq!(
        stored_state(&fixture, changed.id()).await,
        (
            "draft".to_owned(),
            original_note,
            Some("package-changed".to_owned())
        ),
        "a draft on the changed Action keeps its revision and is blocked"
    );
    fixture.finish().await;
}

/// What one activation leaves of a Proposal: its stored state and the carry
/// rows the active activation holds for it, with digests and activation ids
/// named relative to the active and the replaced identity.
async fn outcome(
    fixture: &client_http::ClientFixture,
    id: &str,
    replaced: &ExpectedRegistryIdentity,
    active: &ExpectedRegistryIdentity,
) -> (String, String, Option<String>, Vec<Value>) {
    let (state, revision, blocked) = stored_state(fixture, id).await;
    let rows = fixture
        .database
        .admin
        .query(
            &format!(
                "SELECT jsonb_build_object(
                    'frozen',frozen_action_revision,'current',current_action_revision,
                    'frozenGrant',frozen_system_grant_revision,'currentGrant',current_system_grant_revision,
                    'closure',closure_digest,'from',from_package_digest=$2,
                    'candidate',candidate_package_digest=$3,'activation',activation_id::text=$4)
                   FROM {LEDGER} WHERE proposal_id=$1 AND activation_id::text<>$5
                  ORDER BY 1::text"
            ),
            &[
                &uuid::Uuid::parse_str(id).unwrap(),
                &replaced.package_digest,
                &active.package_digest,
                &active.activation_id,
                &replaced.activation_id,
            ],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    (state, revision, blocked, rows)
}

/// The project bytes a package captures and their Production compilation,
/// as the shared activation support captures them.
fn production_source(source: &Value) -> (Vec<u8>, CompiledRegistry) {
    let mut source = source.clone();
    source["package"] = json!({"sourceRevision":"0".repeat(40)});
    let source_bytes = serde_json::to_vec(&source).unwrap();
    let project = parse_project_json(&source_bytes).expect("package source parses");
    let compiled = compile_project(&project, &[], CompileProfile::Production)
        .expect("package source satisfies production package requirements");
    (source_bytes, compiled)
}

fn canonical(value: &impl serde::Serialize) -> Vec<u8> {
    registry_platform_canonical_json::canonicalize_json(&serde_json::to_value(value).unwrap())
        .unwrap()
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "sha256:{}",
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

/// Prepare an Action-metadata successor whose manifest names `prior` as its
/// predecessor model, with the reviewed descriptor the shared activation
/// support writes for one.
fn prepare_successor(
    prior: &registry_breg::package::CompiledRegistryMigrationBaseline,
    current: &ExpectedRegistryIdentity,
    source: &Value,
    fingerprint: &str,
) -> registry_breg::package::PreparedPackage {
    use registry_breg::migration_plan::{
        MigrationRehearsalReceipt, ReviewedChangeCover, ReviewedMigrationDescriptor,
        ReviewedMigrationFile, ReviewedMigrationRecovery, ReviewedMigrationSource,
    };
    use registry_breg::package::{
        compiled_registry_change_set_from_baseline, prepare_package, CompiledRegistryChangeClass,
        PackageBuildRequest, PackageMigrationPlanInput, PackageSourceFile,
    };
    let (source_bytes, compiled) = production_source(source);
    let changes =
        compiled_registry_change_set_from_baseline(prior, &compiled, &current.package_digest);
    assert!(
        changes.migration_plan.is_none(),
        "this fixture changes only Action metadata"
    );
    let base = "modules/core/migrations/action-contract";
    let descriptor = ReviewedMigrationDescriptor {
        id: "action-contract".into(),
        change_class: CompiledRegistryChangeClass::AccessOrDisclosureChange,
        covers: changes
            .changes
            .iter()
            .filter(|change| change.class != CompiledRegistryChangeClass::CompatibleAdditive)
            .map(ReviewedChangeCover::from)
            .collect(),
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        lock_timeout_ms: 2000,
        statement_timeout_ms: 10000,
        steps: vec![],
        pre_assertions: vec![],
        post_assertions: vec![],
        rehearsal_receipt_path: format!("{base}/rehearsal.json"),
        backup_binding_path: None,
        history: None,
    };
    let bytes = canonical(&descriptor);
    let receipt = MigrationRehearsalReceipt {
        prior_package_digest: current.package_digest.clone(),
        prior_schema_fingerprint: current.schema_fingerprint.clone(),
        plan_sha256: sha256(&bytes),
        sql_sha256: vec![],
        assertion_sha256: vec![],
        fixture_inventory: vec![],
        postgres_major: 17,
        row_assertions: vec![],
        final_schema_fingerprint: fingerprint.into(),
    };
    let journeys = json!({"apiVersion":"id.registrystack.org/formats/breg/journeys/v1","kind":"BRegJourneys",
        "journeys":[{"id":"list-targets","steps":[{"id":"list","recordType":"target","accessProfile":"clerk",
            "claims":{"principal":"fixture","scopes":["proposal:manage"],"purpose":"registry-administration","directClaims":{"jurisdiction":"zone-a"}},
            "request":{"type":"list"},"expect":{"outcome":"success","status":200,"count":0}}]}]});
    prepare_package(PackageBuildRequest {
        from_package_digest: Some(current.package_digest.clone()),
        compiler_source_revision: "0".repeat(40),
        schema_fingerprint: fingerprint.into(),
        project: PackageSourceFile {
            path: "source/registry.yaml".into(),
            bytes: source_bytes,
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".into(),
            bytes: serde_json::to_vec(&journeys).unwrap(),
        },
        migration_plan: PackageMigrationPlanInput::ReviewedSuccessorFromBaseline {
            prior_baseline: Box::new(prior.clone()),
            prior_schema_fingerprint: current.schema_fingerprint.clone(),
            migrations: vec![ReviewedMigrationSource {
                module_id: "core".into(),
                descriptor: ReviewedMigrationFile {
                    path: format!("{base}/descriptor.json"),
                    bytes,
                },
                files: vec![ReviewedMigrationFile {
                    path: descriptor.rehearsal_receipt_path,
                    bytes: canonical(&receipt),
                }],
            }],
        },
    })
    .expect("canonical successor package prepares")
}

/// Publish the Action-metadata successor over the verified archive and load
/// it, without activating it. The successor's fingerprint is measured the way
/// the shared activation support measures it, in a rehearsal that rolls back.
/// The directory lives as long as the answer.
async fn publish_over_archive(
    fixture: &client_http::ClientFixture,
    archive: &registry_breg::package::VerifiedPredecessorPackage,
    source: &Value,
) -> (registry_breg::package::VerifiedPackage, tempfile::TempDir) {
    use registry_breg::generated_ddl::DdlStatementKind;
    use registry_breg::postgres::{
        managed_schema_fingerprint, reconcile_compiled_runtime_acl_for_test, ExpectedManagedCatalog,
    };
    let prior = archive.migration_baseline();
    let current = &fixture.identity;
    let candidate = prepare_successor(prior, current, source, &current.schema_fingerprint);
    let (mut migration, task) = fixture.database.connect_migration().await;
    let tx = migration.transaction().await.unwrap();
    for view in &fixture.registry.ddl().views {
        tx.batch_execute(&format!(
            "DROP VIEW \"{}\".\"{}\" RESTRICT",
            view.schema, view.name
        ))
        .await
        .unwrap();
    }
    for statement in &candidate.manifest().migration_plan.statements {
        if statement.kind != DdlStatementKind::View {
            tx.batch_execute(&statement.sql)
                .await
                .expect("compiler successor DDL rehearses");
        }
    }
    for statement in candidate
        .registry()
        .ddl()
        .statements
        .iter()
        .filter(|statement| statement.kind == DdlStatementKind::View)
    {
        tx.batch_execute(&statement.sql).await.unwrap();
    }
    reconcile_compiled_runtime_acl_for_test(
        &tx,
        candidate.registry(),
        &fixture.database.runtime_role,
    )
    .await
    .unwrap();
    let fingerprint = managed_schema_fingerprint(
        &tx,
        &fixture.database.runtime_role,
        &ExpectedManagedCatalog::compiled(candidate.registry()),
    )
    .await
    .unwrap();
    tx.rollback().await.unwrap();
    drop(migration);
    task.abort();
    let prepared = prepare_successor(prior, current, source, &fingerprint);
    let directory = tempfile::Builder::new()
        .prefix("breg-carry-ledger-")
        .tempdir()
        .unwrap();
    let root = directory.path().canonicalize().unwrap().join("package");
    prepared.publish_to_directory(&root).unwrap();
    let package = registry_breg::package::load_package(
        &root,
        &registry_breg::package::PackageLoadContext {
            posture: registry_platform_config::Posture::Production,
        },
    )
    .unwrap();
    (package, directory)
}

fn apply_request<'a>(
    fixture: &'a client_http::ClientFixture,
    package: &'a registry_breg::package::VerifiedPackage,
    archive: &'a registry_breg::package::VerifiedPredecessorPackage,
) -> registry_breg::migration::ApplyVerifiedPackageRequest<'a> {
    use registry_breg::migration::{
        ActivationDeployment, ApplyPrecondition, ApplyRoles, ApplyTimeouts,
        ApplyVerifiedPackageRequest,
    };
    ApplyVerifiedPackageRequest::new(
        &fixture.database.migration_config,
        package,
        ActivationDeployment::new(
            "local",
            "proposal-carry-ledger-test",
            &fixture.identity.database_id,
        ),
        ApplyPrecondition::Successor {
            current: &fixture.identity,
        },
        ApplyRoles::new(
            &fixture.database.migration_role,
            &fixture.database.runtime_role,
        ),
        ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap(),
        fixture.database.activation_audit(),
    )
    .with_verified_predecessor(archive)
}

async fn active_identity(fixture: &client_http::ClientFixture) -> ExpectedRegistryIdentity {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT active_package_digest,active_activation_id::text,schema_fingerprint,
                    maintenance_status,maintenance_target_package_digest
               FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(3), "ready");
    assert_eq!(row.get::<_, Option<String>>(4), None);
    ExpectedRegistryIdentity {
        package_digest: row.get(0),
        activation_id: row.get(1),
        schema_fingerprint: row.get(2),
        ..fixture.identity.clone()
    }
}

/// The Proposals of the reconciliation scenario: one submission on the
/// Action the successor leaves unchanged, frozen under the archived
/// revision; one submission and one draft on the Action it changes.
struct ReconcileScenario {
    fixture: client_http::ClientFixture,
    published: proposal_activation::PublishedPackage,
    candidate: Value,
    carried: String,
    blocked: String,
    draft: BRegProposal,
}

async fn reconcile_scenario() -> ReconcileScenario {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        archive_earlier(&["correct-name"]),
    )
    .await;
    let (_, carried) = submitted(&fixture.http, "correct-name", "carried").await;
    freeze_under(&fixture, carried.id(), EARLIER_REVISION).await;
    let (_, blocked) = submitted(&fixture.http, "correct-note", "blocked").await;
    let record = create_target(&fixture.http, "draft").await;
    let draft = start(&fixture.http, "correct-note", &record, "draft").await;
    let candidate = changed_action(&permission_only(&source), "correct-note");
    ReconcileScenario {
        fixture,
        published,
        candidate,
        carried: carried.id().to_owned(),
        blocked: blocked.id().to_owned(),
        draft,
    }
}

type Outcomes = Vec<(String, String, Option<String>, Vec<Value>)>;

async fn scenario_outcomes(
    scenario: &ReconcileScenario,
    active: &ExpectedRegistryIdentity,
) -> Outcomes {
    let mut outcomes = Vec::new();
    for id in [
        &scenario.carried,
        &scenario.blocked,
        &scenario.draft.id().to_owned(),
    ] {
        outcomes.push(outcome(&scenario.fixture, id, &scenario.fixture.identity, active).await);
    }
    outcomes
}

/// The outcome an ordinary apply of the scenario's successor leaves.
async fn applied_outcomes() -> Outcomes {
    let scenario = reconcile_scenario().await;
    let archive = scenario.published.predecessor();
    let (package, _directory) =
        publish_over_archive(&scenario.fixture, &archive, &scenario.candidate).await;
    let active = registry_breg::migration::apply_verified_package(apply_request(
        &scenario.fixture,
        &package,
        &archive,
    ))
    .await
    .expect("the successor activates through apply");
    assert_every_submission_is_current_carried_or_blocked(
        &scenario.fixture,
        package.registry(),
        &active,
    )
    .await;
    let outcomes = scenario_outcomes(&scenario, &active).await;
    scenario.fixture.finish().await;
    outcomes
}

/// A target an apply pinned and left unfinished is completed by the
/// reconciliation `bregctl migration reconcile --apply` runs. While it is
/// pinned the runtime refuses Proposal work, so the Proposal state the
/// failed apply's recovery guard checked is the state the completion acts
/// on, and the completion carries and blocks exactly what an apply does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconcile_completes_an_activation_with_the_carry_rows_and_blocks_of_an_apply() {
    use registry_breg::migration_reconcile::{
        reconcile_failed_migration, ReconcileActiveCatalog, ReconcileAudit, ReconcileOutcome,
        ReconcileRequest, ReconcileTimeouts,
    };
    let expected = applied_outcomes().await;

    let scenario = reconcile_scenario().await;
    let fixture = &scenario.fixture;
    let archive = scenario.published.predecessor();
    let (package, _directory) = publish_over_archive(fixture, &archive, &scenario.candidate).await;
    let draft_path = format!("/v1/proposals/{}", scenario.draft.id());
    let (status, headers, observed) =
        clerk_request(fixture.service(), "GET", &draft_path, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{observed}");
    let draft_etag = headers["etag"].to_str().unwrap().to_owned();

    // A session that blocks carry ledger writes, while it permits reads,
    // fails the activation transaction after the package DDL committed, as a
    // lost activation commit leaves it: the target is pinned and its catalog
    // is in place.
    let (mut holder, holder_task) = fixture.database.connect_migration().await;
    let held = holder.transaction().await.unwrap();
    held.batch_execute(&format!("LOCK TABLE {LEDGER} IN SHARE MODE"))
        .await
        .unwrap();
    let refused = registry_breg::migration::apply_verified_package(apply_request(
        fixture, &package, &archive,
    ))
    .await;
    held.rollback().await.unwrap();
    drop(holder);
    holder_task.abort();
    assert!(
        refused.is_err(),
        "the blocked carry ledger write fails the apply"
    );
    let pinned = fixture
        .database
        .admin
        .query_one(
            "SELECT maintenance_status,maintenance_target_package_digest,active_package_digest
               FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        (
            pinned.get::<_, String>(0),
            pinned.get::<_, Option<String>>(1),
            pinned.get::<_, String>(2)
        ),
        (
            "failed".to_owned(),
            Some(package.package_digest().to_owned()),
            fixture.identity.package_digest.clone()
        ),
        "the failed apply pins its target: {refused:?}"
    );
    assert_eq!(
        ledger(fixture).await,
        Vec::<String>::new(),
        "the failed apply wrote no carry row"
    );

    // While the target is pinned the runtime takes no Proposal work.
    let (status, _, answer) = clerk_request(
        fixture.service(),
        "POST",
        &format!("{draft_path}/submit"),
        &[
            ("if-match", &draft_etag),
            ("idempotency-key", "pinned-submit"),
        ],
        Some(json!({})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "Submit while the target is pinned is refused: {answer}"
    );
    assert_eq!(
        stored_state(fixture, scenario.draft.id()).await.0,
        "draft",
        "the refused Submit changed nothing"
    );

    let audit = fixture.database.activation_audit();
    let report = reconcile_failed_migration(ReconcileRequest {
        config: &fixture.database.migration_config,
        target_package: &package,
        current: &fixture.identity,
        current_catalog: ReconcileActiveCatalog::VerifiedPredecessor(&archive),
        migration_role: &fixture.database.migration_role,
        runtime_role: &fixture.database.runtime_role,
        timeouts: ReconcileTimeouts::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap(),
        audit: ReconcileAudit::Execute(&audit),
        operator_reference: "carry-ledger-reconcile",
        proposal_activation_compatibility_inventory: None,
        events: registry_breg::proposal_events::ActivationEventCapture::new("carry-reconcile"),
    })
    .await
    .expect("reconciliation completes the pinned target");
    assert_eq!(report.outcome, ReconcileOutcome::Completable);
    assert!(report.executed);
    let active = active_identity(fixture).await;
    assert_eq!(active.package_digest, package.package_digest());
    assert_every_submission_is_current_carried_or_blocked(fixture, package.registry(), &active)
        .await;
    let reconciled = scenario_outcomes(&scenario, &active).await;
    assert_eq!(
        reconciled[0].3.len(),
        1,
        "the completion carries the unchanged submission: {reconciled:?}"
    );
    assert_eq!(reconciled[1].2.as_deref(), Some("package-changed"));
    assert_eq!(
        reconciled, expected,
        "reconciliation leaves what an apply leaves"
    );
    scenario.fixture.finish().await;
}

/// For one carried and one uncarried submission on each Action, the row
/// policy agrees with the runtime gate that Action exposes. Apply runs
/// `submission_is_compatible` on the review-free `correct-name`. The add link
/// of `correct-note`, whose required Review stays pending, compares
/// `current_action_revision()` before it asks about Review progress.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_row_policy_and_the_runtime_agree_on_carried_and_uncarried_submissions() {
    let mut source = registry_source(false);
    source["reviewAuthorities"] =
        json!({"local-review":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    let note = &mut source["actions"]["correct-note"]["execution"]["proposal"];
    note["review"] = json!({
        "type":"required","authority":"local-review","source":"proposal-carry-ledger",
        "policy":{"id":"note-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}
    });
    note["additions"] = json!({
        "id":"other","maximumBytes":32,"maximumCount":2,
        "contentTypes":["text/plain"],"classification":"restricted"
    });
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][1];
    grant["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("add"));
    grant["readableAttachments"] = json!(["other"]);
    grant["writableAttachments"] = json!(["other"]);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        archive_earlier(&["correct-name", "correct-note"]),
    )
    .await;
    let initial = client_http::ClientHttp::start(
        registry_breg::api::router(successor_service_with(
            &fixture,
            &fixture.registry,
            &fixture.identity,
            with_undecided_review,
        )),
        claims(),
    )
    .await;
    let mut cases = Vec::new();
    for action in ["correct-name", "correct-note"] {
        for carried in [true, false] {
            let name = format!("{action}-{carried}");
            let (record, proposal) = submitted(&initial, action, &name).await;
            cases.push((action, carried, record, proposal.id().to_owned()));
        }
    }
    drop(initial);
    for (_, carried, _, id) in &cases {
        if *carried {
            freeze_under(&fixture, id, EARLIER_REVISION).await;
        }
    }
    let (package, a2) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &permission_only(&source),
    )
    .await;
    let registry = package.registry();
    // Move the other submissions off the current revision after activation:
    // no activation carried them and nothing blocked them.
    for (_, carried, _, id) in &cases {
        if !*carried {
            freeze_under(&fixture, id, EARLIER_REVISION).await;
        }
        assert_eq!(
            carry_rows(&fixture, id, &a2.activation_id).await,
            i64::from(*carried)
        );
        assert_eq!(
            stored_state(&fixture, id).await,
            ("submitted".to_owned(), EARLIER_REVISION.to_owned(), None)
        );
    }
    let service = successor_service_with(&fixture, registry, &a2, with_undecided_review);

    for (action, carried, record, id) in &cases {
        let carried = *carried;
        let observed = frozen(&fixture, id, record).await;
        assert_eq!(
            caller_reads(&fixture, registry, &a2, &observed).await,
            i64::from(carried),
            "the row policy admits the target exactly when carried ({action}, carried: {carried})"
        );
        if *action == "correct-name" {
            let (status, answer) = http_apply(service.clone(), id, &format!("agree-{id}")).await;
            if carried {
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "the carried submission applies: {answer}"
                );
                assert_eq!(answer["state"], "applied");
            } else {
                assert_refused(status, &answer, "the uncarried submission is not applied");
            }
        } else {
            let (status, _, proposal) = clerk_request(
                service.clone(),
                "GET",
                &format!("/v1/proposals/{id}"),
                &[],
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{proposal}");
            let add = &proposal["additions"]["other"]["links"]["add"]["availability"];
            let reason = add["reason"].as_str().unwrap_or_default();
            if carried {
                assert!(add.is_object(), "the add link is offered: {proposal}");
                assert!(
                    ![
                        "already-applied",
                        "rejected",
                        "wrong-state",
                        "limit-reached",
                        "package-changed"
                    ]
                    .contains(&reason),
                    "the add link passes the Action revision check: {proposal}"
                );
            } else {
                assert_eq!(
                    (add["available"].clone(), reason),
                    (json!(false), "package-changed"),
                    "the add link answers to the frozen revision: {proposal}"
                );
            }
        }
    }
    fixture.finish().await;
}
