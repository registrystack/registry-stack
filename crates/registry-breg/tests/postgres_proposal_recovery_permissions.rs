// SPDX-License-Identifier: Apache-2.0
//! Successor activation preserves one usable public recovery path for pending
//! Proposals the candidate would block, and asks for none when it blocks none.
//! An Action the candidate leaves unchanged, measured against the verified
//! predecessor, blocks nothing even when a release moved its revision string.
#![cfg(feature = "postgres-test")]

#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;
#[cfg(feature = "tooling")]
#[path = "support/proposal_activation.rs"]
mod proposal_activation;

use registry_breg::api::{VerifiedClaimValue, VerifiedRequestClaims};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::proposal_retention::{
    ProposalRecoveryGap, ProposalRetentionError, UnrecoverableProposals,
};
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegProposal, BRegProposalQuery, BRegProposalState, BRegRecordFormat,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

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

fn registry_source() -> Value {
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"proposal-recovery-permissions",
            "version":"1",
            "defaultLanguage":"en",
            "canonicalBaseIri":"https://proposal-recovery.example.test"
        },
        "datasets":{"directory": {}},
        "recordTypes":{"target": {
            "primaryDataset":"directory",
            "route":"targets",
            "mutationMode":"mutable",
            "mutationPolicy":{"patch":"proposal-required"},
            "fields":[
                {"id":"name","type":"string","required":true,"maximumLength":64,"classification":"internal"},
                {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}
            ]
        }},
        "actions":{"correct-name": {
            "execution":{"mode":"proposal","proposal":{
                "review":{"type":"none"},
                "application":{"mode":"manual"},
                "retention":{"mode":"retain"}
            }},
            "inputs":[
                {"id":"target","type":"reference","target":"target","required":true,"classification":"internal"},
                {"id":"value","type":"string","required":true,"maximumLength":64,"classification":"internal"}
            ],
            "commitGuards":{"targets":[{"input":"target","revision":"unchanged"}]},
            "plan":{"type":"fixed","effects":[{
                "id":"name",
                "target":{"fromInput":"target"},
                "operation":"patch",
                "set":{"name":{"fromInput":"value"}}
            }]}
        }},
        "accessProfiles":{"clerk": {
            "default":true,
            "principalClaim":"sub",
            "requiredScopes":["proposal:manage"],
            "requiredPurposes":["registry-administration"],
            "permissions":{
                "records":[{
                    "recordType":"target",
                    "operations":["create","get","list"],
                    "readableFields":["name","jurisdiction"],
                    "writableFields":["name","jurisdiction"],
                    "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
                }],
                "actions":[{
                    "action":"correct-name",
                    "operations":["start"],
                    "targets":[{
                        "recordType":"target",
                        "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
                    }]
                }],
                "proposals":[{
                    "action":"correct-name",
                    "operations":["get","list","edit","submit","revise","rebase","retry","cancel","apply"],
                    "party":"owner","readableInputs":["target","value"],
                    "targets":[{
                        "recordType":"target",
                        "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
                    }]
                }]
            }
        }}
    })
}

fn compile(source: &Value) -> registry_breg::CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("Proposal recovery fixture compiles")
}

fn set_operations(profile: &mut Value, operations: Value) {
    // Reading inputs needs Get, so a grant without it reads none.
    if !operations
        .as_array()
        .is_some_and(|operations| operations.contains(&json!("get")))
    {
        profile["permissions"]["proposals"][0]
            .as_object_mut()
            .unwrap()
            .remove("readableInputs");
    }
    profile["permissions"]["proposals"][0]["operations"] = operations;
}

fn add_profile(source: &mut Value, id: &str, operations: Value) {
    let mut profile = source["accessProfiles"]["clerk"].clone();
    profile["default"] = json!(false);
    profile["permissions"]["records"] = json!([]);
    profile["permissions"]["actions"] = json!([]);
    set_operations(&mut profile, operations);
    source["accessProfiles"][id] = profile;
}

fn split_recovery_source(source: &Value) -> Value {
    let mut candidate = source.clone();
    set_operations(&mut candidate["accessProfiles"]["clerk"], json!(["get"]));
    add_profile(&mut candidate, "canceller", json!(["cancel"]));
    candidate
}

/// Rename the Action's plan effect, which changes its definition revision,
/// so every Proposal frozen under the original revision is blocked.
fn changed_action_source(source: &Value) -> Value {
    let mut candidate = source.clone();
    candidate["actions"]["correct-name"]["plan"]["effects"][0]["id"] = json!("rename");
    candidate
}

/// The same project with the Action published under another id, so Proposals
/// started under `correct-name` have no Action in the candidate.
fn renamed_action_source(source: &Value) -> Value {
    serde_json::from_str(
        &serde_json::to_string(source)
            .unwrap()
            .replace("correct-name", "correct-title"),
    )
    .unwrap()
}

fn unrecoverable(open: u64, gap: ProposalRecoveryGap) -> ProposalRetentionError {
    ProposalRetentionError::ActiveProposalRecoveryUnavailable(vec![UnrecoverableProposals {
        action_id: "correct-name".into(),
        open,
        gap,
    }])
}

fn listed_recovery_source(source: &Value) -> Value {
    let mut candidate = source.clone();
    set_operations(&mut candidate["accessProfiles"]["clerk"], json!(["get"]));
    add_profile(
        &mut candidate,
        "recovery-operator",
        json!(["list", "cancel"]),
    );
    candidate
}

async fn start_proposal(fixture: &client_http::ClientFixture) -> BRegProposal {
    let metadata = fixture
        .http
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.target.create", "clerk")
        .unwrap()
    else {
        panic!("target create route must be direct");
    };
    let record = fixture
        .http
        .client
        .create_record(
            &create,
            &BRegCreateRequest::new(map(json!({
                "name":"Before",
                "jurisdiction":"zone-a"
            })))
            .unwrap(),
            &key("recovery-permissions-record"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let action = metadata
        .value
        .select_action("correct-name", "clerk")
        .unwrap();
    let input = BRegActionInvocationRequest::new(
        &action,
        map(json!({
            "target":record.value.data.record_id,
            "value":"After"
        })),
        None,
    )
    .unwrap();
    fixture
        .http
        .client
        .start_proposal(&action, &input, &key("recovery-permissions-start"))
        .await
        .unwrap()
        .value
}

async fn submit_proposal(
    fixture: &client_http::ClientFixture,
    draft: &BRegProposal,
) -> BRegProposal {
    let submit = fixture
        .http
        .client
        .prepare_proposal(
            draft,
            "submit",
            json!({}),
            &key("recovery-permissions-submit"),
        )
        .unwrap();
    fixture
        .http
        .client
        .execute_proposal(&submit)
        .await
        .unwrap()
        .value
}

fn assert_same_action_revision(
    original: &registry_breg::CompiledRegistry,
    candidate: &registry_breg::CompiledRegistry,
) {
    assert_eq!(
        original.actions().actions[0].definition_revision,
        candidate.actions().actions[0].definition_revision,
        "permission-only successors must not reinterpret the frozen Action"
    );
}

fn assert_changed_action_revision(
    original: &registry_breg::CompiledRegistry,
    candidate: &registry_breg::CompiledRegistry,
) {
    assert_ne!(
        original.actions().actions[0].definition_revision,
        candidate.actions().actions[0].definition_revision,
        "the candidate must reinterpret the frozen Action"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn successor_recovery_requires_one_profile_with_a_condition_source_and_cancel() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let _draft = start_proposal(&fixture).await;
    let changed = changed_action_source(&source);

    let mut get_and_cancel = changed.clone();
    set_operations(
        &mut get_and_cancel["accessProfiles"]["clerk"],
        json!(["get", "cancel"]),
    );
    let get_and_cancel = compile(&get_and_cancel);
    assert_changed_action_revision(&original, &get_and_cancel);
    registry_breg::proposal_retention::guard_successor_activation(
        &fixture.database.admin,
        &get_and_cancel,
        None,
        None,
    )
    .await
    .expect("one profile can recover through Get and Cancel");

    let list_and_cancel = compile(&listed_recovery_source(&changed));
    assert_changed_action_revision(&original, &list_and_cancel);
    registry_breg::proposal_retention::guard_successor_activation(
        &fixture.database.admin,
        &list_and_cancel,
        None,
        None,
    )
    .await
    .expect("one profile can recover through a promoted List condition and Cancel");

    let split = compile(&split_recovery_source(&changed));
    assert_changed_action_revision(&original, &split);
    assert_eq!(
        registry_breg::proposal_retention::guard_successor_activation(
            &fixture.database.admin,
            &split,
            None,
            None
        )
        .await,
        Err(unrecoverable(1, ProposalRecoveryGap::NoRecoveryGrant)),
        "Get and Cancel in different authority contexts cannot produce a usable condition"
    );

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn successor_that_keeps_the_action_revision_needs_no_recovery_grant() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let _draft = start_proposal(&fixture).await;

    let split = compile(&split_recovery_source(&source));
    assert_same_action_revision(&original, &split);
    registry_breg::proposal_retention::guard_successor_activation(
        &fixture.database.admin,
        &split,
        None,
        None,
    )
    .await
    .expect("a candidate that blocks no open Proposal needs no recovery grant");

    let mut without_cancel = source.clone();
    set_operations(
        &mut without_cancel["accessProfiles"]["clerk"],
        json!(["get", "list", "edit", "submit"]),
    );
    let without_cancel = compile(&without_cancel);
    assert_same_action_revision(&original, &without_cancel);
    registry_breg::proposal_retention::guard_successor_activation(
        &fixture.database.admin,
        &without_cancel,
        None,
        None,
    )
    .await
    .expect("no profile needs Cancel while every open Proposal keeps its revision");

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn successor_without_the_action_of_open_proposals_is_refused() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let draft = start_proposal(&fixture).await;
    let _submitted = submit_proposal(&fixture, &draft).await;

    let renamed = compile(&renamed_action_source(&source));
    assert!(renamed
        .actions()
        .actions
        .iter()
        .all(|action| action.id != "correct-name"));
    assert_eq!(
        registry_breg::proposal_retention::guard_successor_activation(
            &fixture.database.admin,
            &renamed,
            None,
            None
        )
        .await,
        Err(unrecoverable(1, ProposalRecoveryGap::ActionRemoved)),
        "a removed Action leaves its open Proposals with no recovery path"
    );

    fixture.finish().await;
}

#[cfg(feature = "tooling")]
struct ActiveReady;

#[cfg(feature = "tooling")]
impl registry_breg::api::ReadinessProbe for ActiveReady {
    fn is_ready(&self) -> registry_breg::api::ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

#[cfg(feature = "tooling")]
async fn successor_client(
    fixture: &client_http::ClientFixture,
    registry: registry_breg::CompiledRegistry,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
) -> client_http::ClientHttp {
    use registry_breg::api::{HttpService, ReadRuntimeIdentity};
    use registry_breg::postgres::{
        PostgresRecordMutationService, PostgresRecordReadService, RegistryLockKey,
    };
    use std::sync::Arc;

    let registry = Arc::new(registry);
    let lock = RegistryLockKey::derive(registry.registry_id()).unwrap();
    let audit = registry_breg::audit::test_support::capturing(
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x61; 32].into())
            .unwrap(),
    )
    .0;
    let cursors = Arc::new(
        registry_breg::cursor::CursorCodec::new(
            zeroize::Zeroizing::new(vec![0x62; 32]),
            std::time::Duration::from_secs(300),
        )
        .unwrap(),
    );
    let records = PostgresRecordReadService::new(
        fixture.pool.clone(),
        registry.clone(),
        identity.clone(),
        lock,
        std::time::Duration::from_secs(2),
        audit.clone(),
        cursors.clone(),
    );
    let mutations = PostgresRecordMutationService::new(
        fixture.pool.clone(),
        registry.clone(),
        identity.clone(),
        "proposal-recovery-permissions-test",
        lock,
        std::time::Duration::from_secs(2),
        audit,
    );
    let service = HttpService::new(
        registry,
        ReadRuntimeIdentity {
            package_revision: identity.activation_id,
            schema_fingerprint: identity.schema_fingerprint,
        },
        Arc::new(records),
        Arc::new(ActiveReady),
        cursors,
    )
    .with_postgres_mutations(Arc::new(mutations));
    client_http::ClientHttp::start(registry_breg::api::router(Arc::new(service)), claims()).await
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_split_recovery_successor_preserves_activation_and_pending_work() {
    use registry_breg::migration::{
        apply_verified_package, ActivationDeployment, ApplyPrecondition, ApplyRoles, ApplyTimeouts,
        ApplyVerifiedPackageRequest, MigrationError,
    };
    use std::time::Duration;

    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    let split = split_recovery_source(&changed_action_source(&source));
    assert_changed_action_revision(&original, &compile(&split));
    let package = proposal_activation::verified_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &split,
    )
    .await;
    let before = fixture
        .database
        .admin
        .query_one(
            "SELECT maintenance_status,maintenance_target_package_digest,
                (SELECT count(*)::bigint FROM registry_internal.registry_migrations)
             FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .unwrap();
    let before_status: String = before.get(0);
    let before_target: Option<String> = before.get(1);
    let before_activations: i64 = before.get(2);

    let request = ApplyVerifiedPackageRequest::new(
        &fixture.database.migration_config,
        &package,
        ActivationDeployment::new(
            "local",
            "proposal-recovery-permissions-test",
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
    );
    let ProposalRetentionError::ActiveProposalRecoveryUnavailable(expected) =
        unrecoverable(1, ProposalRecoveryGap::NoRecoveryGrant)
    else {
        unreachable!()
    };
    assert_eq!(
        apply_verified_package(request).await,
        Err(MigrationError::ActiveProposalRecoveryUnavailable(expected))
    );

    let after = fixture
        .database
        .admin
        .query_one(
            "SELECT maintenance_status,maintenance_target_package_digest,
                (SELECT count(*)::bigint FROM registry_internal.registry_migrations),
                EXISTS (SELECT 1 FROM registry_internal.registry_migrations WHERE package_digest=$1)
             FROM registry_internal.registry_state WHERE singleton",
            &[&package.package_digest()],
        )
        .await
        .unwrap();
    assert_eq!(after.get::<_, String>(0), before_status);
    assert_eq!(after.get::<_, Option<String>>(1), before_target);
    assert_eq!(after.get::<_, i64>(2), before_activations);
    assert!(
        !after.get::<_, bool>(3),
        "refusal must not install a ledger row"
    );

    let current = fixture
        .http
        .client
        .read_proposal(&submitted)
        .await
        .unwrap()
        .value;
    assert_eq!(current.state(), BRegProposalState::Submitted);
    assert_eq!(current.revision(), submitted.revision());
    assert_eq!(current.effect_digest(), submitted.effect_digest());
    assert!(current.blocked_reason().is_none());

    fixture.finish().await;
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listed_recovery_profile_cancels_after_real_successor_activation() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    let candidate = listed_recovery_source(&changed_action_source(&source));
    assert_changed_action_revision(&original, &compile(&candidate));

    let (registry, identity) = proposal_activation::activate_successor(&fixture, &candidate).await;
    assert_ne!(identity.activation_id, fixture.identity.activation_id);
    let current = successor_client(&fixture, registry, identity).await;
    let metadata = current
        .client
        .registry_contract(Some("recovery-operator"))
        .await
        .unwrap();
    let collection = metadata
        .value
        .select_proposals("recovery-operator")
        .unwrap();
    let listed = current
        .client
        .list_proposals(&collection, &BRegProposalQuery::default())
        .await
        .unwrap()
        .value
        .items
        .into_iter()
        .find(|proposal| proposal.id() == submitted.id())
        .expect("List returns the pending Proposal under the recovery profile");
    assert!(
        listed
            .link("cancel")
            .and_then(|link| link.availability())
            .is_none_or(|availability| availability.available),
        "List promotes a usable same-profile Cancel condition"
    );
    let cancel = current
        .client
        .prepare_proposal(
            &listed,
            "cancel",
            json!({}),
            &key("recovery-permissions-cancel"),
        )
        .unwrap();
    let cancelled = current
        .client
        .execute_proposal(&cancel)
        .await
        .unwrap()
        .value;
    assert_eq!(cancelled.state(), BRegProposalState::Cancelled);
    // The activation's block advanced the revision once, and Cancel once more.
    assert_eq!(cancelled.revision(), submitted.revision() + 2);

    let clerk_metadata = current
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap();
    let get = clerk_metadata.value.select_proposal_get("clerk").unwrap();
    let observed = current
        .client
        .get_proposal(&get, submitted.id())
        .await
        .unwrap()
        .value;
    assert_eq!(observed.state(), BRegProposalState::Cancelled);
    assert_eq!(observed.revision(), cancelled.revision());

    drop(current);
    fixture.finish().await;
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unchanged_action_with_open_proposals_activates_without_a_cancel_grant() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    let mut candidate = source.clone();
    set_operations(
        &mut candidate["accessProfiles"]["clerk"],
        json!(["get", "list", "edit", "submit", "apply"]),
    );
    assert_same_action_revision(&original, &compile(&candidate));

    let (registry, identity) = proposal_activation::activate_successor(&fixture, &candidate).await;
    assert_ne!(identity.activation_id, fixture.identity.activation_id);
    let current = successor_client(&fixture, registry, identity).await;
    let metadata = current
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let observed = current
        .client
        .get_proposal(&get, submitted.id())
        .await
        .unwrap()
        .value;
    assert_eq!(observed.state(), BRegProposalState::Submitted);
    assert_eq!(observed.revision(), submitted.revision());
    assert_eq!(observed.effect_digest(), submitted.effect_digest());
    assert!(
        observed.blocked_reason().is_none(),
        "an unchanged Action leaves its open Proposals unblocked"
    );

    drop(current);
    fixture.finish().await;
}

/// A revision string an earlier compiler release could have produced for the
/// same Action model.
const EARLIER_REVISION: &str =
    "sha256:0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e";

/// Rewrite one Proposal as an earlier compiler release would have stored it:
/// the same input and effects under another Action revision string. A
/// submission's snapshot names that revision, so its effect digest is
/// recomputed and verified the way the runtime restores it.
async fn freeze_under_an_earlier_revision(fixture: &client_http::ClientFixture, id: &str) {
    use sha2::{Digest, Sha256};
    let id = uuid::Uuid::parse_str(id).unwrap();
    let admin = &fixture.database.admin;
    let row = admin
        .query_opt(
            "SELECT p.snapshot FROM registry_internal.registry_proposal_state s
               JOIN registry_internal.registry_proposal_submissions p
                 USING(action_id,proposal_id,submission_version)
              WHERE s.proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    if let Some(row) = row {
        let mut snapshot: Value = row.get(0);
        snapshot["contractFingerprint"] = json!(EARLIER_REVISION);
        let key = registry_breg::proposal_workflow::ProposalKey::new(
            registry_breg::proposal_workflow::EntityId::new("correct-name").unwrap(),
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
        snapshot["effectDigest"] = json!(digest);
        let frozen: registry_breg::proposal_workflow::ProposalSnapshot =
            serde_json::from_value(snapshot.clone()).unwrap();
        frozen
            .verify_digest(&key)
            .expect("the rewritten snapshot restores as the runtime restores it");
        admin
            .execute(
                "UPDATE registry_internal.registry_proposal_submissions
                    SET contract_fingerprint=$2,effect_digest=$3,snapshot=$4
                  WHERE proposal_id=$1",
                &[&id, &EARLIER_REVISION, &digest, &snapshot],
            )
            .await
            .unwrap();
    }
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_idempotency_links
                SET action_revision=$2 WHERE proposal_id=$1",
            &[&id, &EARLIER_REVISION],
        )
        .await
        .unwrap();
    admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET action_revision=$2
              WHERE proposal_id=$1",
            &[&id, &EARLIER_REVISION],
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

/// A permission-only successor: the Action model is unchanged, and no profile
/// may Cancel, so the activation guard would refuse it if it blocked anything.
fn unchanged_action_without_cancel(source: &Value) -> Value {
    let mut candidate = source.clone();
    set_operations(
        &mut candidate["accessProfiles"]["clerk"],
        json!(["get", "list", "edit", "submit", "apply"]),
    );
    candidate
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_that_moves_an_unchanged_actions_revision_keeps_its_submission_applicable() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    freeze_under_an_earlier_revision(&fixture, submitted.id()).await;
    let candidate = unchanged_action_without_cancel(&source);
    assert_same_action_revision(&original, &compile(&candidate));
    let compiled_candidate = compile(&candidate);
    assert_eq!(
        registry_breg::proposal_retention::guard_successor_activation(
            &fixture.database.admin,
            &compiled_candidate,
            None,
            None,
        )
        .await,
        Err(unrecoverable(1, ProposalRecoveryGap::NoRecoveryGrant)),
        "without the verified predecessor the moved revision reads as a change"
    );
    let predecessor = registry_breg::package::CompiledRegistryMigrationBaseline::from_compiled(
        &fixture.identity.package_digest,
        &fixture.registry,
    );
    registry_breg::proposal_retention::guard_successor_activation(
        &fixture.database.admin,
        &compiled_candidate,
        Some(&predecessor),
        None,
    )
    .await
    .expect("an unchanged Action blocks nothing, so it needs no Cancel grant");

    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &candidate,
    )
    .await;
    let carried = |activation: String| {
        let id = uuid::Uuid::parse_str(submitted.id()).unwrap();
        let admin = &fixture.database.admin;
        async move {
            admin
                .query_one(
                    "SELECT count(*) FROM registry_internal.registry_proposal_activation_compatibility
                      WHERE proposal_id=$1 AND activation_id::text=$2 AND closure_digest IS NULL
                        AND frozen_action_revision=$3",
                    &[&id, &activation, &EARLIER_REVISION],
                )
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };
    let (state, revision, blocked) = stored_state(&fixture, submitted.id()).await;
    assert_eq!(state, "submitted");
    assert_eq!(
        revision, EARLIER_REVISION,
        "frozen work keeps its own revision"
    );
    assert_eq!(blocked, None, "an unchanged Action blocks nothing");
    assert_eq!(
        carried(identity.activation_id.clone()).await,
        1,
        "activation records the carried submission"
    );

    // A role change activates the same package under a new identity, with no
    // predecessor archive, and carries the submission again.
    let identity =
        proposal_activation::reactivate_for_role_change(&fixture, &package, &identity).await;
    assert_eq!(stored_state(&fixture, submitted.id()).await.2, None);
    assert_eq!(carried(identity.activation_id.clone()).await, 1);

    let current = successor_client(&fixture, package.registry().clone(), identity).await;
    let metadata = current
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let observed = current
        .client
        .get_proposal(&get, submitted.id())
        .await
        .unwrap()
        .value;
    assert_eq!(observed.state(), BRegProposalState::Submitted);
    assert!(observed.blocked_reason().is_none());
    let apply = current
        .client
        .prepare_proposal(
            &observed,
            "apply",
            json!({
                "submissionVersion": observed.submission_version(),
                "effectDigest": observed.effect_digest().unwrap(),
            }),
            &key("carried-apply"),
        )
        .unwrap();
    let applied = current
        .client
        .execute_proposal(&apply)
        .await
        .expect("the carried submission applies on its original effects")
        .value;
    assert_eq!(applied.state(), BRegProposalState::Applied);

    drop(current);
    fixture.finish().await;
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_verified_predecessor_a_moved_revision_still_blocks() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    freeze_under_an_earlier_revision(&fixture, submitted.id()).await;
    let mut candidate = source.clone();
    add_profile(&mut candidate, "unrelated-reader", json!(["get"]));
    assert_same_action_revision(&original, &compile(&candidate));

    // Only the candidate's own copy of the predecessor model is available,
    // and the package author controls that copy.
    let _ = proposal_activation::activate_successor(&fixture, &candidate).await;
    let (state, _, blocked) = stored_state(&fixture, submitted.id()).await;
    assert_eq!(state, "submitted");
    assert_eq!(blocked.as_deref(), Some("package-changed"));
    fixture.finish().await;
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_package_block_survives_an_activation_that_restores_the_action() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    let changed = changed_action_source(&source);
    let (changed_package, changed_identity) = proposal_activation::activate_with_compatibility(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &changed,
        None,
    )
    .await;
    assert_eq!(
        stored_state(&fixture, submitted.id()).await.2.as_deref(),
        Some("package-changed")
    );

    // The Review and jobs were withdrawn when the block was set, so lifting
    // it would leave a submission nothing can move.
    let _ = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        changed_package.registry(),
        &changed_identity,
        &source,
    )
    .await;
    let (state, revision, blocked) = stored_state(&fixture, submitted.id()).await;
    assert_eq!(state, "submitted");
    assert_eq!(revision, original.actions().actions[0].definition_revision);
    assert_eq!(blocked.as_deref(), Some("package-changed"));
    fixture.finish().await;
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_draft_on_an_unchanged_action_follows_the_current_revision() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let draft = start_proposal(&fixture).await;
    freeze_under_an_earlier_revision(&fixture, draft.id()).await;
    let candidate = unchanged_action_without_cancel(&source);

    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &candidate,
    )
    .await;
    let registry = package.registry().clone();
    let (state, revision, blocked) = stored_state(&fixture, draft.id()).await;
    assert_eq!(state, "draft");
    assert_eq!(revision, original.actions().actions[0].definition_revision);
    assert_eq!(blocked, None);

    let current = successor_client(&fixture, registry, identity).await;
    let metadata = current
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let observed = current
        .client
        .get_proposal(&get, draft.id())
        .await
        .unwrap()
        .value;
    let submit = current
        .client
        .prepare_proposal(&observed, "submit", json!({}), &key("relabelled-submit"))
        .unwrap();
    let submitted = current
        .client
        .execute_proposal(&submit)
        .await
        .expect("the draft submits under the current Action")
        .value;
    assert_eq!(submitted.state(), BRegProposalState::Submitted);

    drop(current);
    fixture.finish().await;
}
