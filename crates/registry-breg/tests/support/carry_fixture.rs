// SPDX-License-Identifier: Apache-2.0
//! The two-Action carry fixture shared by the Proposal carry suites:
//! `correct-name` and `correct-note` over one `target` Record type.
use super::client_http;
use axum::http::StatusCode;
use registry_breg::api::{VerifiedClaimValue, VerifiedRequestClaims};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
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

pub fn claims() -> VerifiedRequestClaims {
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

pub fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}

pub fn map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

pub const OPERATIONS: [&str; 9] = [
    "get", "list", "edit", "submit", "revise", "rebase", "retry", "cancel", "apply",
];
pub fn action(field: &str, automatic: bool) -> Value {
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

pub fn proposal_grant(action: &str) -> Value {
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
pub fn registry_source(automatic: bool) -> Value {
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

pub fn compile(source: &Value) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).expect("carry fixture compiles")
}

pub fn revision(registry: &CompiledRegistry, action: &str) -> String {
    registry
        .actions()
        .actions
        .iter()
        .find(|candidate| candidate.id == action)
        .expect("the Action is compiled")
        .definition_revision
        .clone()
}

pub async fn create_target(http: &client_http::ClientHttp, name: &str) -> String {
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

pub async fn start(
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

pub async fn submit(
    http: &client_http::ClientHttp,
    draft: &BRegProposal,
    name: &str,
) -> BRegProposal {
    let submit = http
        .client
        .prepare_proposal(draft, "submit", json!({}), &key(&format!("{name}-submit")))
        .unwrap();
    http.client.execute_proposal(&submit).await.unwrap().value
}

/// A target Record and a Proposal submitted on it.
pub async fn submitted(
    http: &client_http::ClientHttp,
    action_id: &str,
    name: &str,
) -> (String, BRegProposal) {
    let record = create_target(http, name).await;
    let draft = start(http, action_id, &record, name).await;
    let submitted = submit(http, &draft, name).await;
    (record, submitted)
}

/// The effect digest of a rewritten `snapshot`, recomputed and verified the way
/// the runtime restores it.
pub fn effect_digest(snapshot: &Value, id: uuid::Uuid, action_id: &str) -> String {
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
    for member in [
        "applicationPreconditions",
        "attachments",
        "evaluationContract",
    ] {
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

pub struct NoToken;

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
pub struct UndecidedReview;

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
pub fn with_undecided_review(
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

/// Add a commit guard on the target's jurisdiction to `correct-name`.
pub fn guarded(source: &Value) -> Value {
    guarded_on(source, "correct-name")
}

/// Add a commit guard on the target's jurisdiction to `action`, a change
/// that needs an `openWork` statement.
pub fn guarded_on(source: &Value, action: &str) -> Value {
    let mut candidate = source.clone();
    candidate["actions"][action]["commitGuards"]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"input":"target","when":{"field":"jurisdiction","equals":"zone-a"}}));
    candidate
}

/// `source` whose Record type arms a timer, invoked as the Immediate Action
/// `activate-target`. `correct-name` writes the timer fields too.
pub fn timed(source: &Value) -> Value {
    let mut source = source.clone();
    let target = source["recordTypes"]["target"].as_object_mut().unwrap();
    target.remove("mutationPolicy");
    target["fields"].as_array_mut().unwrap().extend([
        json!({"id":"activates-at","type":"timestamp","classification":"internal"}),
        json!({"id":"activation-not-after","type":"timestamp","classification":"internal"}),
        json!({"id":"activation-revision","type":"uuid","classification":"internal"}),
    ]);
    target.insert(
        "timers".into(),
        json!([{
            "id":"activate","at":"activates-at","notAfter":"activation-not-after",
            "rearmOn":"activation-revision","invoke":"activate-target",
            "input":{"target":{"fromRecordId":true}}
        }]),
    );
    source["timerGrants"] = json!([{"recordType":"target","timer":"activate"}]);
    source["actions"]["activate-target"] = json!({
        "execution":{"mode":"immediate"},
        "inputs":[{"id":"target","type":"reference","target":"target","required":true,"classification":"internal"}],
        "plan":{"type":"fixed","effects":[{
            "id":"activated","target":{"fromInput":"target"},"operation":"patch",
            "set":{"name":{"value":"Activated"}}
        }]}
    });
    source["actions"]["correct-name"]["plan"]["effects"][0]["set"] = json!({
        "name":{"fromInput":"value"},
        "activates-at":{"value":"2100-06-01T00:00:00Z"},
        "activation-not-after":{"value":"2100-06-02T00:00:00Z"},
        "activation-revision":{"value":"00000000-0000-4000-8000-000000000001"}
    });
    source
}

/// The Function [`scripted`] plans with.
const TIMED_PLAN_PATH: &str = "plans/timed.rhai";
const TIMED_PLAN: &str = r#"fn plan(ctx) {
    #{effects: [#{id: "name", set: #{
        "name": ctx.inputs["value"],
        "note": "Planned",
        "jurisdiction": "zone-a",
        "activates-at": "2100-06-01T00:00:00Z",
        "activation-not-after": "2100-06-02T00:00:00Z",
        "activation-revision": "00000000-0000-4000-8000-000000000001"
    }}]}
}"#;

/// `source`, from [`timed`], with a Function as the Plan of `action`. The
/// Function may apply `operation` to `target`. [`super::proposal_activation`]
/// packages its script.
pub fn scripted(source: &Value, action: &str, target: Value, operation: &str) -> Value {
    let mut source = source.clone();
    source["actionPlans"] = json!({"timed-plan":{"runtime":"rhai","source":TIMED_PLAN_PATH,
        "entrypoint":"plan","abi":"registry.action-plan/v1"}});
    let inputs = source["actions"][action]["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|input| input["id"].clone())
        .collect::<Vec<_>>();
    source["actions"][action]["plan"] = json!({
        "type":"scripted","actionPlan":"timed-plan","inputs":inputs,
        "writes":[{"id":"name","target":target,"operation":operation,
            "fields":["name","note","jurisdiction","activates-at","activation-not-after",
                "activation-revision"]}]
    });
    source["x-fixture-assets"] = json!({ TIMED_PLAN_PATH: TIMED_PLAN });
    source
}

/// How many timer occurrences the database holds.
pub async fn timer_generations(fixture: &client_http::ClientFixture) -> i64 {
    fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_record_timer_generations",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

/// `source` whose `correct-name` takes a `document` and a `note` file, and
/// whose effect promotes `document` into the Record slot `evidence`.
pub fn promoting(source: &Value) -> Value {
    let mut source = source.clone();
    source["recordTypes"]["target"]["attachments"] = json!([
        {"id":"evidence","maximumBytes":64,"contentTypes":["text/plain","application/pdf"],
            "classification":"internal","writeOnce":true},
        {"id":"remark","maximumBytes":64,"contentTypes":["text/plain"],
            "classification":"internal","writeOnce":true}
    ]);
    let action = &mut source["actions"]["correct-name"];
    action["execution"]["proposal"]["attachments"] = json!([
        {"id":"document","required":false,"maximumBytes":32,
            "contentTypes":["text/plain"],"classification":"internal"},
        {"id":"note","required":false,"maximumBytes":32,
            "contentTypes":["text/plain"],"classification":"internal"}
    ]);
    action["plan"]["effects"][0]["attachments"] = json!({"evidence":{"fromAttachment":"document"}});
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["readableAttachments"] = json!(["document", "note"]);
    grant["writableAttachments"] = json!(["document", "note"]);
    source
}

/// Submit a `correct-name` Proposal holding a small text file in each of
/// `slots`.
pub async fn submitted_with_files(
    http: &client_http::ClientHttp,
    slots: &[&str],
    name: &str,
) -> BRegProposal {
    let record = create_target(http, name).await;
    let mut draft = start(http, "correct-name", &record, name).await;
    for slot in slots {
        draft = http
            .client
            .upload_proposal_attachment(
                &draft,
                slot,
                "text/plain",
                b"file",
                &key(&format!("{name}-{slot}")),
            )
            .await
            .unwrap()
            .value;
    }
    submit(http, &draft, name).await
}

struct ActiveReady;

impl registry_breg::api::ReadinessProbe for ActiveReady {
    fn is_ready(&self) -> registry_breg::api::ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

pub fn successor_mutations(
    fixture: &client_http::ClientFixture,
    registry: Arc<CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
) -> registry_breg::postgres::PostgresRecordMutationService {
    audited_mutations(fixture, registry, identity, audit())
}

/// Longer than a test holds a lock that others wait for.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

pub fn audited_mutations(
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
        LOCK_TIMEOUT,
        audit,
    )
}

pub fn audit() -> registry_breg::audit::RegistryAudit {
    capturing_audit().0
}

pub fn capturing_audit() -> (
    registry_breg::audit::RegistryAudit,
    registry_breg::audit::test_support::AuditCapture,
) {
    registry_breg::audit::test_support::capturing(
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x61; 32].into())
            .unwrap(),
    )
}

/// The HTTP service of a successor activation over the fixture database.
pub fn successor_service(
    fixture: &client_http::ClientFixture,
    registry: &CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
) -> Arc<registry_breg::api::HttpService> {
    successor_service_with(fixture, registry, identity, |mutations| mutations)
}

/// The HTTP service of an activation over the fixture database, its
/// mutation service shaped by `configure`.
pub fn successor_service_with(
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

/// Send one request through the real router as the clerk.
pub async fn clerk_request(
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
