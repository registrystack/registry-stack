// SPDX-License-Identifier: Apache-2.0
//! The two-Action carry fixture shared by the Proposal carry suites:
//! `correct-name` and `correct-note` over one `target` Record type.
use super::client_http;
use registry_breg::api::{VerifiedClaimValue, VerifiedRequestClaims};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::CompiledRegistry;
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegProposal, BRegRecordFormat,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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
        .push(json!({"input":"target","field":"jurisdiction","equals":"zone-a"}));
    candidate
}
