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
#[allow(dead_code)]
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

fn immediate_action_source(source: &Value) -> Value {
    let mut source = source.clone();
    source["actions"]["correct-name"]["execution"] = json!({"mode":"immediate"});
    source["recordTypes"]["target"]
        .as_object_mut()
        .unwrap()
        .remove("mutationPolicy");
    let permissions = &mut source["accessProfiles"]["clerk"]["permissions"];
    permissions["actions"][0]["operations"] = json!(["invoke"]);
    permissions.as_object_mut().unwrap().remove("proposals");
    source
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
    // Activation blocks submissions, never drafts.
    let draft = start_proposal(&fixture).await;
    let _submitted = submit_proposal(&fixture, &draft).await;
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
        &registry_breg::proposal_retention::OpenWorkStatements::new(),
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
        &registry_breg::proposal_retention::OpenWorkStatements::new(),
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
            None,
            &registry_breg::proposal_retention::OpenWorkStatements::new()
        )
        .await,
        Err(unrecoverable(1, ProposalRecoveryGap::NoRecoveryGrant)),
        "Get and Cancel in different authority contexts cannot produce a usable condition"
    );

    fixture.finish().await;
}

/// The Action's `target` input now names Record type `site`, and the clerk's
/// Proposal grant names `granted`. A Proposal submitted before the move
/// still stores a `target` Record.
fn moved_reference_source(source: &Value, granted: &[&str]) -> Value {
    let mut candidate = source.clone();
    let mut site = candidate["recordTypes"]["target"].clone();
    site["route"] = json!("sites");
    candidate["recordTypes"]["site"] = site;
    candidate["actions"]["correct-name"]["inputs"][0]["target"] = json!("site");
    let permissions = &mut candidate["accessProfiles"]["clerk"]["permissions"];
    let mut record = permissions["records"][0].clone();
    record["recordType"] = json!("site");
    permissions["records"].as_array_mut().unwrap().push(record);
    permissions["actions"][0]["targets"][0]["recordType"] = json!("site");
    let target = permissions["proposals"][0]["targets"][0].clone();
    permissions["proposals"][0]["targets"] = granted
        .iter()
        .map(|record_type| {
            let mut target = target.clone();
            target["recordType"] = json!(record_type);
            target
        })
        .collect();
    candidate
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_grant_must_name_the_record_type_of_every_stored_input_target() {
    let source = registry_source();
    let fixture = client_http::ClientFixture::start(compile(&source), claims()).await;
    let draft = start_proposal(&fixture).await;
    let _submitted = submit_proposal(&fixture, &draft).await;
    let guard = |candidate: registry_breg::CompiledRegistry| {
        let fixture = &fixture;
        async move {
            registry_breg::proposal_retention::guard_successor_activation(
                &fixture.database.admin,
                &candidate,
                None,
                None,
                &registry_breg::proposal_retention::OpenWorkStatements::new(),
            )
            .await
        }
    };

    guard(compile(&moved_reference_source(
        &source,
        &["site", "target"],
    )))
    .await
    .expect("a grant that keeps the stored Record type can still Cancel");
    assert_eq!(
        guard(compile(&moved_reference_source(&source, &["site"]))).await,
        Err(unrecoverable(1, target_not_granted(false))),
        "Cancel inspects the stored `target` Record, which this grant no longer names"
    );

    fixture.finish().await;
}

fn target_not_granted(can_resubmit: bool) -> ProposalRecoveryGap {
    ProposalRecoveryGap::RecordTypeNotGranted {
        record_type: "target".into(),
        profiles: vec!["clerk".into()],
        can_resubmit,
    }
}

/// [`moved_reference_source`] with Record type `target` removed.
fn removed_reference_source(source: &Value) -> Value {
    let mut candidate = moved_reference_source(source, &["site"]);
    candidate["recordTypes"]
        .as_object_mut()
        .unwrap()
        .remove("target");
    candidate["accessProfiles"]["clerk"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .retain(|record| record["recordType"] != "target");
    candidate
}

#[cfg(feature = "tooling")]
fn resubmit(
    revisions: Option<Vec<String>>,
) -> registry_breg::proposal_retention::OpenWorkStatements {
    BTreeMap::from([(
        "correct-name".to_owned(),
        registry_breg::migration_plan::OpenWorkStatement {
            action: "correct-name".to_owned(),
            mode: registry_breg::migration_plan::OpenWorkMode::Resubmit,
            revisions,
        },
    )])
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resubmit_waives_only_the_record_types_of_the_submissions_it_names() {
    let source = registry_source();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let draft = start_proposal(&fixture).await;
    let _submitted = submit_proposal(&fixture, &draft).await;
    let predecessor = published.predecessor();
    let guard = |candidate: Value, statements| {
        let (fixture, predecessor) = (&fixture, &predecessor);
        async move {
            registry_breg::proposal_retention::guard_successor_activation(
                &fixture.database.admin,
                &compile(&candidate),
                Some(predecessor.migration_baseline()),
                None,
                &statements,
            )
            .await
        }
    };
    let none = registry_breg::proposal_retention::OpenWorkStatements::new;
    let moved = moved_reference_source(&source, &["site"]);
    assert_eq!(
        guard(moved.clone(), none()).await,
        Err(unrecoverable(1, target_not_granted(true)))
    );
    guard(moved.clone(), resubmit(None))
        .await
        .expect("the operator ends the Proposals a stated resubmit blocks");
    assert_eq!(
        guard(moved.clone(), resubmit(Some(vec!["sha256:other".into()]))).await,
        Err(unrecoverable(1, target_not_granted(true))),
        "a resubmit of other revisions ends nothing here"
    );
    let mut without_cancel = moved;
    set_operations(
        &mut without_cancel["accessProfiles"]["clerk"],
        json!(["get", "list", "apply"]),
    );
    assert_eq!(
        guard(without_cancel, resubmit(None)).await,
        Err(unrecoverable(1, ProposalRecoveryGap::NoRecoveryGrant)),
        "resubmit never waives the recovery grant itself"
    );

    let removed = removed_reference_source(&source);
    assert_eq!(
        guard(removed.clone(), none()).await,
        Err(unrecoverable(
            1,
            ProposalRecoveryGap::RecordTypeRemoved {
                record_type: "target".into(),
                can_resubmit: true,
            }
        ))
    );
    guard(removed.clone(), resubmit(None))
        .await
        .expect("a stated resubmit ends submissions that name a removed Record type");
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET state='draft'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        guard(removed, resubmit(None)).await,
        Err(unrecoverable(
            1,
            ProposalRecoveryGap::DraftRecordTypeRemoved {
                record_type: "target".into(),
            }
        )),
        "no statement waives a draft that names a removed Record type"
    );
    fixture.finish().await;
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_grant_target_is_counted_and_not_refused() {
    let source = registry_source();
    let fixture = client_http::ClientFixture::start(compile(&source), claims()).await;
    let draft = start_proposal(&fixture).await;
    let _submitted = submit_proposal(&fixture, &draft).await;
    let before = compile(&moved_reference_source(&source, &["site", "target"]));
    let after = compile(&moved_reference_source(&source, &["site"]));
    assert_same_action_revision(&before, &after);
    // The submission stands under the Action both packages share.
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET action_revision=$1",
            &[&after.actions().actions[0].definition_revision],
        )
        .await
        .unwrap();
    let baseline = registry_breg::package::CompiledRegistryMigrationBaseline::from_compiled(
        "sha256:prior",
        &before,
    );
    registry_breg::proposal_retention::guard_successor_activation(
        &fixture.database.admin,
        &after,
        Some(&baseline),
        None,
        &registry_breg::proposal_retention::OpenWorkStatements::new(),
    )
    .await
    .expect("a permission-only successor blocks nothing");
    assert_eq!(
        registry_breg::proposal_retention::count_dropped_recovery_targets(
            &fixture.database.admin,
            &after,
            &baseline,
        )
        .await
        .unwrap(),
        [registry_breg::proposal_retention::DroppedRecoveryTarget {
            action_id: "correct-name".into(),
            profile_id: "clerk".into(),
            record_type: "target".into(),
            open: 1,
        }]
    );
    assert_eq!(
        registry_breg::open_work_report::open_proposal_impacts(
            &fixture.database.admin,
            &after,
            Some(&baseline),
            &fixture.identity,
            &registry_breg::proposal_retention::OpenWorkStatements::new(),
        )
        .await
        .unwrap(),
        [registry_breg::open_work_report::OpenProposalImpact {
            action_id: "correct-name".into(),
            closed_to_new_work: false,
            continues: 0,
            blocked: 0,
            oldest_blocked_at: None,
            blocked_by_detail: Default::default(),
            review_requests_unsettled: 0,
            may_be_blocked: 0,
            may_be_blocked_by_record_type: Default::default(),
            additional_forms_changed: 0,
            dropped_recovery_targets: vec![registry_breg::open_work_report::DroppedTarget {
                profile_id: "clerk".into(),
                record_type: "target".into(),
                open: 1,
            }],
        }],
        "the report names an Action whose revision the dropped grant left unchanged"
    );
    assert!(
        registry_breg::proposal_retention::count_dropped_recovery_targets(
            &fixture.database.admin,
            &before,
            &baseline,
        )
        .await
        .unwrap()
        .is_empty()
    );
    fixture.finish().await;
}

/// Each party of a profile recovers through its own entry, so one entry that
/// still names the Record type does not cover for another that lost it.
#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_entry_that_loses_recovery_is_counted() {
    let fixture = client_http::ClientFixture::start(compile(&registry_source()), claims()).await;
    let _draft = start_proposal(&fixture).await;
    let mut source = moved_reference_source(&registry_source(), &["site", "target"]);
    source["actions"]["correct-name"]["execution"]["proposal"]["subject"] =
        json!({"input":"target","field":"name"});
    // The field that names the subject is not the clerk's to write.
    let site = &mut source["accessProfiles"]["clerk"]["permissions"]["records"][1];
    site["operations"] = json!(["get", "list"]);
    site.as_object_mut().unwrap().remove("writableFields");
    let entries = |source: &mut Value, change: &dyn Fn(&mut Vec<Value>)| {
        change(
            source["accessProfiles"]["clerk"]["permissions"]["proposals"]
                .as_array_mut()
                .unwrap(),
        );
    };
    entries(&mut source, &|entries| {
        let mut owner = entries[0].clone();
        owner["party"] = json!("owner");
        let mut subject = owner.clone();
        subject["party"] = json!("subject");
        subject["operations"] = json!(["get", "cancel"]);
        *entries = vec![owner, subject];
    });
    let before = compile(&source);
    let baseline = registry_breg::package::CompiledRegistryMigrationBaseline::from_compiled(
        "sha256:prior",
        &before,
    );
    let without = |entry: &mut Value, operation: &str| {
        entry["operations"]
            .as_array_mut()
            .unwrap()
            .retain(|held| held != operation);
    };
    let only_site = |entry: &mut Value| {
        entry["targets"]
            .as_array_mut()
            .unwrap()
            .retain(|target| target["recordType"] == "site");
    };
    type Change<'a> = Box<dyn Fn(&mut Vec<Value>) + 'a>;
    let cases: [(&str, Change<'_>, u64); 6] = [
        ("nothing changes", Box::new(|_| {}), 0),
        (
            "the subject entry drops the stored Record type",
            Box::new(|entries| only_site(&mut entries[1])),
            1,
        ),
        (
            "the owner entry drops the stored Record type",
            Box::new(|entries| only_site(&mut entries[0])),
            1,
        ),
        (
            "the subject entry keeps Get and loses Cancel",
            Box::new(|entries| without(&mut entries[1], "cancel")),
            1,
        ),
        (
            "the profile loses every Proposal entry on the Action",
            Box::new(Vec::clear),
            1,
        ),
        (
            "one entry for every caller replaces both",
            Box::new(|entries| {
                entries.truncate(1);
                entries[0].as_object_mut().unwrap().remove("party");
            }),
            0,
        ),
    ];
    for (why, change, open) in cases {
        let mut candidate = source.clone();
        entries(&mut candidate, &*change);
        let dropped = registry_breg::proposal_retention::count_dropped_recovery_targets(
            &fixture.database.admin,
            &compile(&candidate),
            &baseline,
        )
        .await
        .unwrap();
        let expected = (open > 0)
            .then(
                || registry_breg::proposal_retention::DroppedRecoveryTarget {
                    action_id: "correct-name".into(),
                    profile_id: "clerk".into(),
                    record_type: "target".into(),
                    open,
                },
            )
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(dropped, expected, "{why}");
    }
    fixture.finish().await;
}

#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requester_cancels_across_a_moved_reference_the_grant_still_names() {
    let source = registry_source();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &proposal_activation::stating(
            &moved_reference_source(&source, &["site", "target"]),
            "correct-name",
            "continue",
        ),
    )
    .await;
    // The moved Plan no longer writes `target`, so the submission is blocked.
    let blocked: Option<String> = fixture
        .database
        .admin
        .query_one(
            "SELECT blocked_detail FROM registry_internal.registry_proposal_state",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(blocked.as_deref(), Some("outside-ceiling"));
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
        .expect("the requester still reads the blocked Proposal")
        .value;
    let cancel = current
        .client
        .prepare_proposal(&observed, "cancel", json!({}), &key("moved-cancel"))
        .unwrap();
    let cancelled = current
        .client
        .execute_proposal(&cancel)
        .await
        .unwrap()
        .value;
    assert_eq!(cancelled.state(), BRegProposalState::Cancelled);
    drop(current);
    fixture.finish().await;
}

/// The operator path never loads an input target, so it still lists and ends
/// a Proposal whose stored input target names a Record type that is gone.
#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_ends_a_proposal_whose_input_record_type_is_gone() {
    use registry_breg::postgres::{ExpectedManagedCatalog, RegistryLockKey};
    use registry_breg::proposal_retention::ProposalRetentionOperatorService;
    use registry_breg::review_recovery::{
        ProposalCancellationScope, ReviewRecoveryOperatorService,
    };
    let source = registry_source();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &proposal_activation::stating(
            &moved_reference_source(&source, &["site"]),
            "correct-name",
            "resubmit",
        ),
    )
    .await;
    let detail: Option<String> = fixture
        .database
        .admin
        .query_one(
            "SELECT blocked_detail FROM registry_internal.registry_proposal_state",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(detail.as_deref(), Some("statement-resubmit"));

    // The operator's view of the registry has no `target` Record type. The
    // catalog stays that of the verified active package.
    let service = || {
        ProposalRetentionOperatorService::new_for_test(
            compile(&removed_reference_source(&source)),
            identity.clone(),
            ExpectedManagedCatalog::compiled(package.registry()),
            RegistryLockKey::derive(package.registry().registry_id()).unwrap(),
            fixture.database.migration_config.clone(),
            fixture.database.migration_role.clone(),
            fixture.database.runtime_role.clone(),
            fixture.database.activation_audit(),
        )
    };
    let listed = service()
        .list(Some("correct-name"), None, 100)
        .await
        .unwrap();
    assert!(serde_json::to_string(&listed)
        .unwrap()
        .contains(submitted.id()));
    let cancelled = ReviewRecoveryOperatorService::over_retention_service_for_test(service())
        .cancel_proposal(ProposalCancellationScope {
            action_id: "correct-name",
            proposal_id: uuid::Uuid::parse_str(submitted.id()).unwrap(),
            operator_reference: "case-1",
        })
        .await
        .unwrap();
    assert_eq!(cancelled.state, "cancelled");
    let events: Vec<String> = fixture
        .database
        .admin
        .query(
            "SELECT event_type FROM registry_internal.registry_outbox
              WHERE trigger='proposal-lifecycle' ORDER BY record_revision DESC LIMIT 2",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(events, ["proposal.cancelled", "proposal.blocked"]);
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
        &registry_breg::proposal_retention::OpenWorkStatements::new(),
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
        &registry_breg::proposal_retention::OpenWorkStatements::new(),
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
    let immediate = compile(&immediate_action_source(&source));
    for (candidate, gap) in [
        (&renamed, ProposalRecoveryGap::ActionRemoved),
        (&immediate, ProposalRecoveryGap::NotProposalMode),
    ] {
        assert_eq!(
            registry_breg::proposal_retention::guard_successor_activation(
                &fixture.database.admin,
                candidate,
                None,
                None,
                &registry_breg::proposal_retention::OpenWorkStatements::new()
            )
            .await,
            Err(unrecoverable(1, gap)),
            "such a candidate leaves the open Proposals with no recovery path"
        );
    }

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
    client_http::ClientHttp::start(
        registry_breg::api::router(successor_service(fixture, registry, identity)),
        claims(),
    )
    .await
}

#[cfg(feature = "tooling")]
fn successor_service(
    fixture: &client_http::ClientFixture,
    registry: registry_breg::CompiledRegistry,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
) -> std::sync::Arc<registry_breg::api::HttpService> {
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
    Arc::new(service)
}

/// Send one request through the real router as the clerk.
#[cfg(feature = "tooling")]
async fn clerk_request(
    service: std::sync::Arc<registry_breg::api::HttpService>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (axum::http::StatusCode, axum::http::HeaderMap, Value) {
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
        ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60)).unwrap(),
        fixture.database.activation_audit(),
    );
    let ProposalRetentionError::ActiveProposalRecoveryUnavailable(expected) =
        unrecoverable(1, ProposalRecoveryGap::NoRecoveryGrant)
    else {
        unreachable!()
    };
    fixture
        .database
        .provision_policy_roles(package.registry())
        .await;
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

/// Every submitted Proposal is frozen under its Action's current revision,
/// carried by the active activation, or blocked by an activation
/// (`package-changed`). Run after each activation.
#[cfg(feature = "tooling")]
async fn assert_every_submission_is_current_carried_or_blocked(
    fixture: &client_http::ClientFixture,
    registry: &registry_breg::CompiledRegistry,
    active: &registry_breg::postgres::ExpectedRegistryIdentity,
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
                  OR s.blocked_reason='package-changed'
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
        "submissions neither current, carried by the active activation, nor package-blocked: {:?}",
        escaped
            .iter()
            .map(|row| row.get::<_, uuid::Uuid>(0))
            .collect::<Vec<_>>()
    );
}

/// Carry rows that name this Proposal for one activation.
#[cfg(feature = "tooling")]
async fn carry_rows(fixture: &client_http::ClientFixture, id: &str, activation: &str) -> i64 {
    fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_activation_compatibility
              WHERE proposal_id=$1 AND activation_id::text=$2",
            &[&uuid::Uuid::parse_str(id).unwrap(), &activation],
        )
        .await
        .unwrap()
        .get(0)
}

/// Prepare Apply on the observed submission and run it.
#[cfg(feature = "tooling")]
async fn apply_observed(
    current: &client_http::ClientHttp,
    id: &str,
    idempotency: &str,
) -> Result<BRegProposal, registry_breg_client::BaseRegistryClientError> {
    let metadata = current
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let observed = current.client.get_proposal(&get, id).await.unwrap().value;
    let apply = current
        .client
        .prepare_proposal(
            &observed,
            "apply",
            json!({
                "submissionVersion": observed.submission_version(),
                "effectDigest": observed.effect_digest().unwrap(),
            }),
            &key(idempotency),
        )
        .unwrap();
    current
        .client
        .execute_proposal(&apply)
        .await
        .map(|applied| applied.value)
}

/// An earlier release stored the Action under another revision string, and
/// its sealed archive says so. The successor leaves the Action's behaviour
/// unchanged, so the submission stored under that string is carried.
#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_that_moves_an_unchanged_actions_revision_keeps_its_submission_applicable() {
    let source = registry_source();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        Some(proposal_activation::Earlier {
            revision: EARLIER_REVISION,
            actions: &["correct-name"],
        }),
    )
    .await;
    let predecessor = published.predecessor();
    assert_eq!(
        predecessor.migration_baseline().actions.actions[0].definition_revision,
        EARLIER_REVISION,
        "the archive stores the earlier release's revision string"
    );
    // The runtime serves the earlier release's revision string, so the
    // submission is frozen under it.
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    assert_eq!(
        stored_state(&fixture, submitted.id()).await.1,
        EARLIER_REVISION
    );
    let candidate = unchanged_action_without_cancel(&source);
    let compiled_candidate = compile(&candidate);
    assert_same_action_revision(&compile(&source), &compiled_candidate);
    assert_eq!(
        registry_breg::proposal_retention::guard_successor_activation(
            &fixture.database.admin,
            &compiled_candidate,
            None,
            None,
            &registry_breg::proposal_retention::OpenWorkStatements::new(),
        )
        .await,
        Err(unrecoverable(1, ProposalRecoveryGap::NoRecoveryGrant)),
        "without the verified predecessor the moved revision reads as a change"
    );
    registry_breg::proposal_retention::guard_successor_activation(
        &fixture.database.admin,
        &compiled_candidate,
        Some(predecessor.migration_baseline()),
        None,
        &registry_breg::proposal_retention::OpenWorkStatements::new(),
    )
    .await
    .expect("an unchanged Action blocks nothing, so it needs no Cancel grant");

    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &predecessor,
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
    assert_every_submission_is_current_carried_or_blocked(&fixture, package.registry(), &identity)
        .await;

    // A role change activates the same package under a new identity, with no
    // predecessor archive, and carries what the replaced activation carried.
    let identity =
        proposal_activation::reactivate_for_role_change(&fixture, &package, &identity).await;
    assert_eq!(stored_state(&fixture, submitted.id()).await.2, None);
    assert_eq!(carried(identity.activation_id.clone()).await, 1);
    assert_every_submission_is_current_carried_or_blocked(&fixture, package.registry(), &identity)
        .await;

    let current = successor_client(&fixture, package.registry().clone(), identity).await;
    let applied = apply_observed(&current, submitted.id(), "carried-apply")
        .await
        .expect("the carried submission applies on its original effects");
    assert_eq!(applied.state(), BRegProposalState::Applied);

    drop(current);
    fixture.finish().await;
}

/// A role change carries only what stood under the activation it replaces.
/// A submission frozen under an earlier revision whose block was lifted
/// outside activation stood under neither the archived revision nor a carry
/// row, so the role change blocks it and Apply is refused.
#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_does_not_carry_a_submission_the_replaced_activation_left_blocked() {
    let source = registry_source();
    let original = compile(&source);
    let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
    let draft = start_proposal(&fixture).await;
    let submitted = submit_proposal(&fixture, &draft).await;
    let id = uuid::Uuid::parse_str(submitted.id()).unwrap();
    let set_block = |reason: Option<&'static str>| {
        let admin = &fixture.database.admin;
        async move {
            admin
                .execute(
                    "UPDATE registry_internal.registry_proposal_state SET blocked_reason=$2
                      WHERE proposal_id=$1",
                    &[&id, &reason],
                )
                .await
                .unwrap();
        }
    };
    set_block(Some("application-refused")).await;

    let changed = changed_action_source(&source);
    assert_changed_action_revision(&original, &compile(&changed));
    let (package, identity) = proposal_activation::activate_unverified(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &changed,
    )
    .await;
    assert_eq!(
        stored_state(&fixture, submitted.id()).await,
        (
            "submitted".to_owned(),
            original.actions().actions[0].definition_revision.clone(),
            Some("package-changed".to_owned())
        ),
        "an activation that changes the Action replaces an application block"
    );
    assert_eq!(
        carry_rows(&fixture, submitted.id(), &identity.activation_id).await,
        0
    );
    assert_every_submission_is_current_carried_or_blocked(&fixture, package.registry(), &identity)
        .await;

    // Stand in for any path that lifts a block on a submitted Proposal.
    set_block(None).await;
    let identity = proposal_activation::change_roles(&fixture, &package, &identity, 1)
        .await
        .expect("the operator accepts the submission the role change blocks");
    assert_eq!(
        carry_rows(&fixture, submitted.id(), &identity.activation_id).await,
        0,
        "the replaced activation neither archived this revision nor carried the submission"
    );
    assert_eq!(
        stored_state(&fixture, submitted.id()).await.2.as_deref(),
        Some("package-changed")
    );
    assert_every_submission_is_current_carried_or_blocked(&fixture, package.registry(), &identity)
        .await;

    // The client offers no Apply link, so send Apply to the route directly.
    let service = successor_service(&fixture, package.registry().clone(), identity);
    let path = format!("/v1/proposals/{}", submitted.id());
    let (status, headers, observed) = clerk_request(service.clone(), "GET", &path, &[], None).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{observed}");
    assert_eq!(observed["blockedReason"], "package-changed", "{observed}");
    let etag = headers["etag"].to_str().unwrap().to_owned();
    let (status, _, refused) = clerk_request(
        service,
        "POST",
        &format!("{path}/apply"),
        &[("if-match", &etag), ("idempotency-key", "uncarried-apply")],
        Some(json!({
            "submissionVersion": observed["submissionVersion"],
            "effectDigest": observed["effectDigest"],
        })),
    )
    .await;
    assert_eq!(
        (status, refused["code"].clone()),
        (
            axum::http::StatusCode::PRECONDITION_FAILED,
            json!("precondition.failed")
        ),
        "a submission no activation carried is not applied: {refused}"
    );
    assert_eq!(stored_state(&fixture, submitted.id()).await.0, "submitted");
    fixture.finish().await;
}

/// A candidate that changes the Action but whose own predecessor baseline
/// shows the Action as it is now, stored under the submission's revision.
#[cfg(feature = "tooling")]
fn forged_unchanged_baseline(
    fixture: &client_http::ClientFixture,
    changed: &Value,
) -> registry_breg::package::CompiledRegistryMigrationBaseline {
    let mut baseline = registry_breg::package::CompiledRegistryMigrationBaseline::from_compiled(
        &fixture.identity.package_digest,
        &fixture.registry,
    );
    baseline.actions = compile(changed).actions().clone();
    baseline.actions.actions[0].definition_revision = fixture.registry.actions().actions[0]
        .definition_revision
        .clone();
    baseline
}

/// Only the verified active archive decides that an Action is unchanged:
/// neither the candidate's own predecessor baseline nor a baseline bound
/// with `with_predecessor_migration_baseline` carries a submission.
#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_verified_archive_carries_a_submission_across_a_changed_action() {
    for bind in [false, true] {
        let source = registry_source();
        let original = compile(&source);
        let fixture = client_http::ClientFixture::start(original.clone(), claims()).await;
        let draft = start_proposal(&fixture).await;
        let submitted = submit_proposal(&fixture, &draft).await;
        let changed = changed_action_source(&source);
        assert_changed_action_revision(&original, &compile(&changed));
        let baseline = forged_unchanged_baseline(&fixture, &changed);

        let identity = proposal_activation::activate_successor_claiming_baseline(
            &fixture,
            &fixture.registry,
            &fixture.identity,
            &baseline,
            &changed,
            bind,
        )
        .await;
        let (state, _, blocked) = stored_state(&fixture, submitted.id()).await;
        assert_eq!(state, "submitted");
        assert_eq!(
            blocked.as_deref(),
            Some("package-changed"),
            "a baseline the archive did not supply decides nothing (bound: {bind})"
        );
        assert_eq!(
            carry_rows(&fixture, submitted.id(), &identity.activation_id).await,
            0
        );
        fixture.finish().await;
    }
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
    let (changed_package, changed_identity, changed_published) =
        proposal_activation::activate_published(
            &fixture,
            &fixture.registry,
            &fixture.identity,
            &changed,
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
        &changed_published.predecessor(),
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
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let draft = start_proposal(&fixture).await;
    freeze_under_an_earlier_revision(&fixture, draft.id()).await;
    let candidate = unchanged_action_without_cancel(&source);

    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &candidate,
    )
    .await;
    let registry = package.registry().clone();
    let (state, revision, blocked) = stored_state(&fixture, draft.id()).await;
    assert_eq!(state, "draft");
    assert_eq!(
        revision,
        fixture.registry.actions().actions[0].definition_revision
    );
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
