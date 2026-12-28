// SPDX-License-Identifier: Apache-2.0
//! The Proposal carry ledger. Activation writes a row for a submission on an
//! Action the successor leaves unchanged, and the runtime and the target
//! Record row policies accept that row in place of revision equality, only
//! while the activation that wrote it is active. Only the migration role
//! writes the ledger.
#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/carry_fixture.rs"]
#[allow(dead_code)]
mod carry_fixture;
#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;
#[path = "support/proposal_activation.rs"]
#[allow(dead_code)]
mod proposal_activation;
use carry_fixture::*;

use axum::http::StatusCode;
use registry_breg::postgres::ExpectedRegistryIdentity;
use registry_breg::CompiledRegistry;
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegProposal, BRegRecordFormat,
};
use serde_json::{json, Value};
use std::cell::Cell;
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

/// Serve and seal `actions` under the earlier release's revision string.
fn earlier(actions: &'static [&'static str]) -> Option<proposal_activation::Earlier<'static>> {
    Some(proposal_activation::Earlier {
        revision: EARLIER_REVISION,
        actions,
    })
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
    let role_kind = if settings.contains(&("registry.principal", SYSTEM_PRINCIPAL)) {
        registry_breg::generated_ddl::PolicyRoleKind::System
    } else {
        registry_breg::generated_ddl::PolicyRoleKind::Proposal
    };
    let profile = settings
        .iter()
        .find(|(name, _)| *name == "registry.access_profile")
        .expect("every session names its access profile")
        .1;
    tx.batch_execute(&fixture.database.set_policy_role(role_kind, profile))
        .await
        .unwrap();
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
        |mutations| mutations,
        earlier(&["correct-name"]),
    )
    .await;
    let (record, submitted) = submitted(&fixture.http, "correct-name", "stale").await;
    let a2_source = permission_only(&source);
    assert_same_revisions(&compile(&source), &compile(&a2_source));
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
        |mutations| mutations,
        earlier(&["correct-name"]),
    )
    .await;
    let (carried_record, carried) = submitted(&fixture.http, "correct-name", "carried").await;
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
    // Submit the second under A2's revision and move it off that revision:
    // no activation carried it and nothing blocked it.
    let successor = client_http::ClientHttp::start(
        registry_breg::api::router(successor_service(&fixture, package.registry(), &a2)),
        claims(),
    )
    .await;
    let (uncarried_record, uncarried) = submitted(&successor, "correct-name", "uncarried").await;
    drop(successor);
    freeze_under(&fixture, uncarried.id(), EARLIER_REVISION).await;
    assert_eq!(all_carry_rows(&fixture, uncarried.id()).await, 0);
    assert_eq!(stored_state(&fixture, uncarried.id()).await.2, None);

    assert_runtime_cannot_write_the_ledger(&fixture, carried.id()).await;
    let reactivated = proposal_activation::change_roles(&fixture, &package, &a2, 1)
        .await
        .expect("the operator accepts the submission the role change blocks");
    assert_blocked(&fixture, uncarried.id(), "not-carried-forward").await;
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
        |mutations| mutations,
        earlier(&["correct-name"]),
    )
    .await;
    let (applied_record, applied) = submitted(&fixture.http, "correct-name", "system").await;
    let (tampered_record, tampered) = submitted(&fixture.http, "correct-name", "tampered").await;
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
async fn activation_relabels_every_unblocked_draft_and_blocks_none() {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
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
        ("draft".to_owned(), revision(registry, "correct-note"), None),
        "a draft on the changed Action is saved input: it follows the candidate revision"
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
        ApplyTimeouts::new(LOCK_TIMEOUT, Duration::from_secs(30)).unwrap(),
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
        |mutations| mutations,
        earlier(&["correct-name"]),
    )
    .await;
    let (_, carried) = submitted(&fixture.http, "correct-name", "carried").await;
    let (_, blocked) = submitted(&fixture.http, "correct-note", "blocked").await;
    let record = create_target(&fixture.http, "draft").await;
    let draft = start(&fixture.http, "correct-note", &record, "draft").await;
    // A guard change whose reviewed migration states `resubmit` blocks
    // `correct-note`.
    let candidate = proposal_activation::stating(
        &guarded_on(&permission_only(&source), "correct-note"),
        "correct-note",
        "resubmit",
    );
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
    let (package, _published) = proposal_activation::publish_successor(
        &scenario.fixture,
        &scenario.fixture.registry,
        &scenario.fixture.identity,
        archive.migration_baseline(),
        &scenario.candidate,
    )
    .await;
    scenario
        .fixture
        .database
        .provision_policy_roles(package.registry())
        .await;
    let active = registry_breg::migration::apply_verified_package(
        apply_request(&scenario.fixture, &package, &archive).with_accepted_blocks(1),
    )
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
        ReconcileRequest, ReconcileTimeouts, MIGRATION_RECONCILE_AUDIT_SCHEMA,
    };
    let expected = applied_outcomes().await;

    let scenario = reconcile_scenario().await;
    let fixture = &scenario.fixture;
    let archive = scenario.published.predecessor();
    let (package, _published) = proposal_activation::publish_successor(
        fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &scenario.candidate,
    )
    .await;
    let draft_path = format!("/v1/proposals/{}", scenario.draft.id());
    let (status, headers, observed) =
        clerk_request(fixture.service(), "GET", &draft_path, &[], None).await;
    assert_eq!(status, StatusCode::OK, "{observed}");
    let draft_etag = headers["etag"].to_str().unwrap().to_owned();

    // A session that blocks carry ledger writes, while it permits reads,
    // fails the activation transaction after the package DDL committed, as a
    // lost activation commit leaves it: the target is pinned and its catalog
    // is in place.
    fixture
        .database
        .provision_policy_roles(package.registry())
        .await;
    let (mut holder, holder_task) = fixture.database.connect_migration().await;
    let held = holder.transaction().await.unwrap();
    held.batch_execute(&format!("LOCK TABLE {LEDGER} IN SHARE MODE"))
        .await
        .unwrap();
    let refused = registry_breg::migration::apply_verified_package(
        apply_request(fixture, &package, &archive).with_accepted_blocks(1),
    )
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
    let completed = fixture
        .database
        .activation_audit_entries()
        .into_iter()
        .filter(|entry| {
            entry["schema"] == MIGRATION_RECONCILE_AUDIT_SCHEMA && entry["phase"] == "response"
        })
        .map(|entry| entry["record"]["blockedOpenWork"].clone())
        .collect::<Vec<_>>();
    assert_eq!(
        completed,
        [json!({"proposals": {"statement-resubmit": 1}, "importRuns": 0})]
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
        |mutations| mutations,
        earlier(&["correct-name", "correct-note"]),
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
        let (record, proposal) = submitted(&initial, action, &format!("{action}-true")).await;
        cases.push((action, true, record, proposal.id().to_owned()));
    }
    drop(initial);
    let (package, a2) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &permission_only(&source),
    )
    .await;
    let registry = package.registry();
    // Submit the others under A2's revisions and move them off those
    // revisions: no activation carried them and nothing blocked them.
    let successor = client_http::ClientHttp::start(
        registry_breg::api::router(successor_service_with(
            &fixture,
            registry,
            &a2,
            with_undecided_review,
        )),
        claims(),
    )
    .await;
    for action in ["correct-name", "correct-note"] {
        let (record, proposal) = submitted(&successor, action, &format!("{action}-false")).await;
        cases.push((action, false, record, proposal.id().to_owned()));
    }
    drop(successor);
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

/// The block a Proposal holds and the detail code that says why.
async fn block(fixture: &client_http::ClientFixture, id: &str) -> (Option<String>, Option<String>) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT blocked_reason,blocked_detail
               FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(id).unwrap()],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

/// A `correct-name` submission on a database whose active package is a
/// published archive of `source`, then `candidate` activated over that
/// verified archive.
async fn carried_across(
    source: &Value,
    candidate: &Value,
) -> (
    client_http::ClientFixture,
    String,
    registry_breg::package::VerifiedPackage,
    ExpectedRegistryIdentity,
) {
    let (fixture, published) = proposal_activation::start_over_published_package(
        source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, submitted) = submitted(&fixture.http, "correct-name", "open-work").await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        candidate,
    )
    .await;
    assert_ne!(
        revision(&fixture.registry, "correct-name"),
        revision(package.registry(), "correct-name"),
        "the candidate changes the Action's definition revision"
    );
    (fixture, submitted.id().to_owned(), package, identity)
}

async fn assert_carried(
    fixture: &client_http::ClientFixture,
    id: &str,
    package: &registry_breg::package::VerifiedPackage,
    identity: &ExpectedRegistryIdentity,
    why: &str,
) {
    assert_eq!(block(fixture, id).await, (None, None), "{why}");
    assert_eq!(
        carry_rows(fixture, id, &identity.activation_id).await,
        1,
        "{why}"
    );
    assert_every_submission_is_current_carried_or_blocked(fixture, package.registry(), identity)
        .await;
}

async fn assert_blocked(fixture: &client_http::ClientFixture, id: &str, detail: &str) {
    assert_eq!(
        block(fixture, id).await,
        (Some("package-changed".to_owned()), Some(detail.to_owned())),
        "the activation blocks the submission and says why"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plan_only_change_carries_the_submission_and_it_applies() {
    let source = registry_source(false);
    let (fixture, id, package, identity) =
        carried_across(&source, &changed_action(&source, "correct-name")).await;
    assert_carried(
        &fixture,
        &id,
        &package,
        &identity,
        "a Plan change needs no statement",
    )
    .await;
    let service = successor_service(&fixture, package.registry(), &identity);
    let (status, answer) = http_apply(service, &id, "plan-only-apply").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the carried submission applies: {answer}"
    );
    assert_eq!(answer["state"], "applied");
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_input_change_carries_the_submission() {
    let source = registry_source(false);
    let mut candidate = source.clone();
    candidate["actions"]["correct-name"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"remark","type":"string","required":false,"maximumLength":64,"classification":"internal"}));
    candidate["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("remark"));
    let (fixture, id, package, identity) = carried_across(&source, &candidate).await;
    assert_carried(
        &fixture,
        &id,
        &package,
        &identity,
        "an input change needs no statement",
    )
    .await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guard_change_whose_open_work_states_resubmit_blocks() {
    let source = registry_source(false);
    let candidate = proposal_activation::stating(&guarded(&source), "correct-name", "resubmit");
    let (fixture, id, package, identity) = carried_across(&source, &candidate).await;
    assert_blocked(&fixture, &id, "statement-resubmit").await;
    assert_eq!(carry_rows(&fixture, &id, &identity.activation_id).await, 0);
    assert_every_submission_is_current_carried_or_blocked(&fixture, package.registry(), &identity)
        .await;
    fixture.finish().await;
}

/// `source` with exactly `guards` as the target guards of `correct-name`.
fn with_guards(source: &Value, guards: Value) -> Value {
    let mut source = source.clone();
    let action = source["actions"]["correct-name"].as_object_mut().unwrap();
    action.remove("commitGuards");
    if guards.as_array().is_some_and(|guards| !guards.is_empty()) {
        action.insert("commitGuards".into(), json!({ "targets": guards }));
    }
    source
}

/// The guard changes a submission is carried across, as the frozen and the
/// active guards. No frozen guard fails on the fixture's Record, and the
/// active note guard would.
fn guard_changes() -> [(&'static str, Value, Value); 5] {
    let unchanged = json!({"input":"target","revision":"unchanged"});
    let before = json!({"input":"target","when":{"field":"note","equals":"Before"}});
    let other = json!({"input":"target","when":{"field":"note","equals":"Other"}});
    [
        ("added", json!([unchanged]), json!([unchanged, other])),
        ("first added", json!([]), json!([unchanged, other])),
        (
            "changed",
            json!([unchanged, before]),
            json!([unchanged, other]),
        ),
        ("removed", json!([unchanged, before]), json!([unchanged])),
        ("last removed", json!([unchanged, before]), json!([])),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_submission_carried_across_a_guard_change_applies_under_its_frozen_guards() {
    let source = registry_source(false);
    let mut answers = Vec::new();
    let mut expected = Vec::new();
    for (change, frozen, active) in guard_changes() {
        let candidate =
            proposal_activation::stating(&with_guards(&source, active), "correct-name", "continue");
        let (fixture, id, package, identity) =
            carried_across(&with_guards(&source, frozen), &candidate).await;
        assert_carried(&fixture, &id, &package, &identity, change).await;
        let service = successor_service(&fixture, package.registry(), &identity);
        let (status, answer) = http_apply(service, &id, "guard-change-apply").await;
        answers.push((change, status, answer["code"].clone()));
        expected.push((change, StatusCode::OK, Value::Null));
        fixture.finish().await;
    }
    assert_eq!(answers, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_worker_applies_a_carried_submission_under_its_frozen_guards() {
    let source = registry_source(true);
    let (change, frozen, active) = guard_changes()
        .into_iter()
        .find(|(change, ..)| *change == "changed")
        .unwrap();
    let candidate =
        proposal_activation::stating(&with_guards(&source, active), "correct-name", "continue");
    let (fixture, id, package, identity) =
        carried_across(&with_guards(&source, frozen), &candidate).await;
    assert_carried(&fixture, &id, &package, &identity, change).await;
    let mutations = audited_mutations(
        &fixture,
        Arc::new(package.registry().clone()),
        identity,
        audit(),
    );
    while mutations
        .run_automatic_proposal_once_for_test()
        .await
        .expect("the engine worker runs")
    {}
    assert_eq!(stored_state(&fixture, &id).await.0, "applied");
    assert_eq!(block(&fixture, &id).await, (None, None));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carried_submission_whose_frozen_guard_fails_is_blocked_for_rebase() {
    let source = registry_source(false);
    let mut answers = Vec::new();
    let mut expected = Vec::new();
    for (change, frozen, active) in guard_changes().into_iter().skip(2) {
        let candidate =
            proposal_activation::stating(&with_guards(&source, active), "correct-name", "continue");
        let (fixture, id, package, identity) =
            carried_across(&with_guards(&source, frozen), &candidate).await;
        assert_carried(&fixture, &id, &package, &identity, change).await;
        // Change only the guarded value, so the revision guard still holds.
        let entity = &package.registry().entities()["target"];
        assert_eq!(
            fixture
                .database
                .admin
                .execute(
                    &format!(
                        "UPDATE registry_data.\"{}\" SET \"{}\"='Other'",
                        entity.physical_table, entity.fields["note"].physical_name
                    ),
                    &[],
                )
                .await
                .unwrap(),
            1
        );
        let service = successor_service(&fixture, package.registry(), &identity);
        let (status, answer) = http_apply(service, &id, "guard-change-refused").await;
        answers.push((
            change,
            status,
            answer["code"].clone(),
            block(&fixture, &id).await.0,
        ));
        expected.push((
            change,
            StatusCode::PRECONDITION_FAILED,
            json!("action.guard-failed"),
            Some("application-rebase".to_owned()),
        ));
        fixture.finish().await;
    }
    assert_eq!(answers, expected);
}

/// A frozen effect arms the timers of the Record it writes when the active
/// Action plans the same writes with a Function.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_submission_carried_to_a_function_plan_arms_the_timers_it_wrote() {
    let source = timed(&registry_source(false));
    let candidate = scripted(
        &source,
        "correct-name",
        json!({"fromInput":"target"}),
        "patch",
    );
    let (fixture, id, package, identity) = carried_across(&source, &candidate).await;
    assert_carried(
        &fixture,
        &id,
        &package,
        &identity,
        "a Plan change needs no statement",
    )
    .await;
    let service = successor_service(&fixture, package.registry(), &identity);
    let (status, answer) = http_apply(service, &id, "function-plan-apply").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(timer_generations(&fixture).await, 1);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_mode_change_blocks_every_open_submission() {
    let source = registry_source(false);
    let mut candidate = source.clone();
    candidate["actions"]["correct-name"]["execution"]["proposal"]["application"] =
        json!({"mode":"automatic","maximumAttempts":3});
    // A package that states `continue` across the swap is refused.
    let candidate = proposal_activation::stating(&candidate, "correct-name", "resubmit");
    let (fixture, id, _, _) = carried_across(&source, &candidate).await;
    assert_blocked(&fixture, &id, "application-mode-changed").await;
    fixture.finish().await;
}

fn with_numbered_notice(timing: &str) -> Value {
    let mut source = registry_source(false);
    source["recordTypes"]["notice"] = json!({
        "primaryDataset":"directory","route":"notices","mutationMode":"mutable",
        "fields":[
            {"id":"code","type":"string","required":true,"maximumLength":32,
             "classification":"internal","generate":{"type":"sequence","prefix":"N-",
             "minimumDigits":4,"scope":["jurisdiction"]}},
            {"id":"jurisdiction","type":"string","required":true,"maximumLength":64,
             "classification":"internal"}
        ]
    });
    let action = &mut source["actions"]["correct-name"];
    action["execution"]["proposal"]["allocateIdentifiers"] = json!(timing);
    action["execution"]["proposal"]["attachments"] = json!([{
        "id":"note","required":false,"maximumBytes":32,
        "contentTypes":["text/plain"],"classification":"internal"
    }]);
    action["plan"]["effects"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"notice","target":{"recordType":"notice"},"operation":"create",
            "set":{"jurisdiction":{"value":"zone-a"}}
        }));
    let permissions = &mut source["accessProfiles"]["clerk"]["permissions"];
    permissions["records"].as_array_mut().unwrap().push(json!({
        "recordType":"notice","operations":["get"],"readableFields":["code","jurisdiction"],
        "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
    }));
    let grant = &mut permissions["proposals"][0];
    grant.as_object_mut().unwrap().remove("party");
    grant["readableAttachments"] = json!(["note"]);
    grant["writableAttachments"] = json!(["note"]);
    for grant in ["actions", "proposals"] {
        permissions[grant][0]["targets"].as_array_mut().unwrap().push(json!({
            "recordType":"notice","rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
        }));
    }
    source
}

async fn reservations_and_receipt(fixture: &client_http::ClientFixture) -> (Vec<String>, Value) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT ARRAY(SELECT generated_value
                        FROM registry_internal.registry_generated_identifier_reservations
                       ORDER BY generated_value), to_jsonb(a)
           FROM registry_internal.registry_proposal_applications a",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identifier_allocation_switch_blocks_carried_work_and_preserves_issued_numbers() {
    for (before, after) in [("submit", "apply"), ("apply", "submit")] {
        let source = with_numbered_notice(before);
        let (fixture, published) = proposal_activation::start_over_published_package(
            &source,
            claims(),
            |mutations| mutations,
            None,
        )
        .await;
        let first = submitted_with_files(&fixture.http, &["note"], "first").await;
        let (_, second) = submitted(&fixture.http, "correct-name", "second").await;
        let cancelled = if before == "submit" {
            let proposal = submitted_with_files(&fixture.http, &["note"], "cancelled").await;
            let cancel = fixture
                .http
                .client
                .prepare_proposal(&proposal, "cancel", json!({}), &key("withdraw-notice"))
                .unwrap();
            Some(
                fixture
                    .http
                    .client
                    .execute_proposal(&cancel)
                    .await
                    .unwrap()
                    .value,
            )
        } else {
            None
        };
        let compatible = changed_action(&source, "correct-name");
        let (package, active, archive) =
            proposal_activation::activate_published_over_verified_predecessor(
                &fixture,
                &fixture.registry,
                &fixture.identity,
                &published.predecessor(),
                &compatible,
            )
            .await;
        for proposal in [&first, &second] {
            assert_carried(
                &fixture,
                proposal.id(),
                &package,
                &active,
                "unchanged timing",
            )
            .await;
        }
        let service = successor_service(&fixture, package.registry(), &active);
        let (status, answer) = http_apply(service, first.id(), "apply-first").await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        let issued = reservations_and_receipt(&fixture).await;
        assert_eq!(issued.1["proposal_id"], first.id());
        let expected = if before == "submit" {
            vec!["N-0001", "N-0002", "N-0003"]
        } else {
            vec!["N-0001"]
        };
        assert_eq!(issued.0, expected);

        let mut candidate = proposal_activation::stating(&compatible, "correct-name", "resubmit");
        candidate["actions"]["correct-name"]["execution"]["proposal"]["allocateIdentifiers"] =
            json!(after);
        let (next, identity) = proposal_activation::activate_successor_over_verified_predecessor(
            &fixture,
            package.registry(),
            &active,
            &archive.predecessor(),
            &candidate,
        )
        .await;
        assert_blocked(&fixture, second.id(), "identifier-allocation-changed").await;
        assert_eq!(
            carry_rows(&fixture, second.id(), &identity.activation_id).await,
            0
        );
        let service = successor_service(&fixture, next.registry(), &identity);
        // Another clerk needs current Record Get on both applied targets.
        // The timing switch must not reinterpret the frozen create as new work.
        let reader = registry_breg::api::VerifiedRequestClaims::authenticated_with_actor_kind(
            "sub",
            "other-clerk",
            ["proposal:manage".into()].into(),
            Some("registry-administration".into()),
            [(
                "jurisdiction".into(),
                registry_breg::api::VerifiedClaimValue::direct_string("zone-a").unwrap(),
            )]
            .into(),
            registry_platform_oidc::ActorKind::Human,
        )
        .unwrap();
        let current =
            client_http::ClientHttp::start(registry_breg::api::router(service.clone()), reader)
                .await;
        // A cancelled Submit also retained a complete prospective row.
        for retained in std::iter::once(&first).chain(cancelled.as_ref()) {
            let note = registry_platform_httputil::reqwest_client()
                .get(format!(
                    "{}/v1/proposals/{}/attachments/note?accessProfile=clerk&submissionVersion=1",
                    current.base_url,
                    retained.id()
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(note.status(), StatusCode::OK);
            assert_eq!(note.bytes().await.unwrap().as_ref(), b"file");
        }
        drop(current);
        let (status, answer) = http_apply(service, second.id(), "apply-second").await;
        assert_refused(status, &answer, "timing changed after a compatible upgrade");
        assert_eq!(reservations_and_receipt(&fixture).await, issued);
        fixture.finish().await;
    }
}

/// The `target` type `correct-name` writes, beside an `other` type no
/// Action writes.
fn with_unwritten_type(source: &Value) -> Value {
    let mut source = source.clone();
    source["recordTypes"]["other"] = json!({
        "primaryDataset":"directory","route":"others","mutationMode":"mutable",
        "fields":[{"id":"label","type":"string","required":true,"maximumLength":64,"classification":"internal"}]
    });
    source
}

/// `source` with the optional string field `extra` on `record_type`.
fn with_optional_field(source: &Value, record_type: &str) -> Value {
    let mut candidate = source.clone();
    candidate["recordTypes"][record_type]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"extra","type":"string","required":false,"maximumLength":64,"classification":"internal"}));
    candidate
}

/// [`with_optional_field`] with a lookup that reads the field.
fn with_read_field(source: &Value, record_type: &str) -> Value {
    let mut candidate = with_optional_field(source, record_type);
    candidate["recordTypes"][record_type]["lookups"] =
        json!([{"id":"by-extra","fields":["extra"]}]);
    candidate
}

/// The Apply answer, and the revision and name of the only target Record.
async fn apply_and_read(
    fixture: &client_http::ClientFixture,
    package: &registry_breg::package::VerifiedPackage,
    identity: &ExpectedRegistryIdentity,
    id: &str,
) -> (StatusCode, Value, i64, String) {
    let service = successor_service(fixture, package.registry(), identity);
    let (status, answer) = http_apply(service, id, "apply-over-the-field").await;
    let entity = &package.registry().entities()["target"];
    let row = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT record_revision,\"{}\" FROM registry_data.\"{}\"",
                entity.fields["name"].physical_name, entity.physical_table
            ),
            &[],
        )
        .await
        .unwrap();
    (status, answer, row.get(0), row.get(1))
}

/// The later activation declares a hook that asks whether the field changed.
/// The frozen copy does not name the field, and Apply answers "no". The service
/// has no destination for the hook, so sending it would refuse the Apply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_submission_goes_on_over_two_activations_that_leave_an_added_field_empty() {
    let source = registry_source(false);
    let first = with_optional_field(&source, "target");
    let mut second = first.clone();
    second["recordTypes"]["target"]["hooks"] = json!([{
        "id":"extra-changed","phase":"after","trigger":"patched","projection":["extra"],
        "when":{"changed":["extra"]},
        "handler":{"type":"url","destinationId":"observer"}
    }]);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, submitted) = submitted(&fixture.http, "correct-name", "two-steps").await;
    let (package, active, archive) =
        proposal_activation::activate_published_over_verified_predecessor(
            &fixture,
            &fixture.registry,
            &fixture.identity,
            &published.predecessor(),
            &first,
        )
        .await;
    assert_carried(&fixture, submitted.id(), &package, &active, "the field").await;
    let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        package.registry(),
        &active,
        &archive.predecessor(),
        &second,
    )
    .await;
    assert_eq!(block(&fixture, submitted.id()).await, (None, None));
    let (status, answer, revision, name) =
        apply_and_read(&fixture, &package, &active, submitted.id()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!((revision, name.as_str()), (2, "After"));
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_worker_applies_a_submission_over_an_unread_field() {
    let source = registry_source(true);
    let (fixture, id, package, identity) =
        carried_across(&source, &with_optional_field(&source, "target")).await;
    assert_carried(
        &fixture,
        &id,
        &package,
        &identity,
        "nothing reads the field",
    )
    .await;
    let mutations = audited_mutations(
        &fixture,
        Arc::new(package.registry().clone()),
        identity,
        audit(),
    );
    while mutations
        .run_automatic_proposal_once_for_test()
        .await
        .expect("the engine worker runs")
    {}
    assert_eq!(stored_state(&fixture, &id).await.0, "applied");
    fixture.finish().await;
}

/// The value arrives without a Record revision, which every write of BReg
/// moves, so only the comparison with the frozen copy can see it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_value_in_an_added_field_stops_the_submission() {
    let source = registry_source(false);
    let (fixture, id, package, identity) =
        carried_across(&source, &with_optional_field(&source, "target")).await;
    assert_eq!(block(&fixture, &id).await, (None, None));
    let entity = &package.registry().entities()["target"];
    let filled = fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\"='Filled'",
                entity.physical_table, entity.fields["extra"].physical_name
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(filled, 1);
    let (status, answer, _, name) = apply_and_read(&fixture, &package, &identity, &id).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{answer}");
    assert_eq!(
        block(&fixture, &id).await.0.as_deref(),
        Some("application-rebase")
    );
    assert_eq!(name, "Before");
    fixture.finish().await;
}

/// The clerk, who applies, reaches other Records in the same package.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unread_field_beside_another_row_boundary_blocks() {
    let source = registry_source(false);
    let mut candidate = with_optional_field(&source, "target");
    candidate["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"] =
        json!("unrestricted");
    let (fixture, id, _, _) = carried_across(&source, &candidate).await;
    assert_blocked(&fixture, &id, "shape-changed").await;
    fixture.finish().await;
}

/// `correct-name` creates a numbered notice beside its change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_submission_that_creates_a_record_goes_on_over_an_unread_field() {
    let source = with_numbered_notice("apply");
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, submitted) = submitted(&fixture.http, "correct-name", "creates").await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &with_optional_field(&source, "notice"),
    )
    .await;
    assert_carried(&fixture, submitted.id(), &package, &identity, "the notice").await;
    let (status, answer, ..) = apply_and_read(&fixture, &package, &identity, submitted.id()).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(reservations_and_receipt(&fixture).await.0, ["N-0001"]);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shape_change_blocks_only_on_a_type_the_frozen_effect_writes() {
    let source = with_unwritten_type(&registry_source(false));
    let (fixture, id, _, _) = carried_across(&source, &with_read_field(&source, "target")).await;
    assert_blocked(&fixture, &id, "shape-changed").await;
    fixture.finish().await;

    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, submitted) = submitted(&fixture.http, "correct-name", "unwritten").await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &with_read_field(&source, "other"),
    )
    .await;
    assert_eq!(
        revision(package.registry(), "correct-name"),
        revision(&fixture.registry, "correct-name"),
        "the Action's revision does not cover a type it does not write"
    );
    assert_eq!(
        block(&fixture, submitted.id()).await,
        (None, None),
        "a shape change on a type the submission does not write blocks nothing"
    );
    assert_every_submission_is_current_carried_or_blocked(&fixture, package.registry(), &identity)
        .await;
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frozen_effect_outside_the_candidate_ceiling_blocks() {
    let source = registry_source(false);
    let mut candidate = source.clone();
    candidate["actions"]["correct-name"]["plan"]["effects"][0] = json!({
        "id":"note","target":{"fromInput":"target"},"operation":"patch",
        "set":{"note":{"fromInput":"value"}}
    });
    let (fixture, id, _, _) = carried_across(&source, &candidate).await;
    assert_blocked(&fixture, &id, "outside-ceiling").await;
    fixture.finish().await;
}

/// An index on a written type changes neither the Action nor the Record
/// shape: the successor plan classes it compatible-additive and activation
/// blocks nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_index_only_successor_blocks_nothing() {
    let source = registry_source(false);
    let mut candidate = source.clone();
    candidate["recordTypes"]["target"]["indexes"] = json!([{"id":"by-name","fields":["name"]}]);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let changes = registry_breg::package::compiled_registry_change_set_from_baseline(
        published.predecessor().migration_baseline(),
        &compile(&candidate),
        &fixture.identity.package_digest,
    );
    assert!(
        changes
            .changes
            .iter()
            .any(|change| change.code
                == registry_breg::package::CompiledRegistryChangeCode::IndexAdded),
        "the plan shows the index: {:?}",
        changes.changes
    );
    assert!(
        changes.changes.iter().all(|change| change.class
            == registry_breg::package::CompiledRegistryChangeClass::CompatibleAdditive),
        "the plan classes the index compatible-additive: {:?}",
        changes.changes
    );
    let (_, submitted) = submitted(&fixture.http, "correct-name", "indexed").await;
    let draft = start(
        &fixture.http,
        "correct-note",
        &create_target(&fixture.http, "indexed-draft").await,
        "indexed-draft",
    )
    .await;
    let (_, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &candidate,
    )
    .await;
    assert_eq!(block(&fixture, submitted.id()).await, (None, None));
    assert_eq!(block(&fixture, draft.id()).await, (None, None));
    assert_eq!(
        stored_state(&fixture, submitted.id()).await.1,
        revision(&fixture.registry, "correct-name"),
        "the submission stays frozen under the unchanged revision"
    );
    assert_eq!(
        carry_rows(&fixture, submitted.id(), &identity.activation_id).await,
        0
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_draft_is_never_blocked_and_follows_the_candidate_revision() {
    let source = registry_source(false);
    // Not even `resubmit` blocks a draft.
    let candidate = proposal_activation::stating(&guarded(&source), "correct-name", "resubmit");
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let record = create_target(&fixture.http, "draft").await;
    let draft = start(&fixture.http, "correct-name", &record, "draft").await;
    let (package, _) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &candidate,
    )
    .await;
    assert_eq!(
        stored_state(&fixture, draft.id()).await,
        (
            "draft".to_owned(),
            revision(package.registry(), "correct-name"),
            None
        ),
        "a draft is saved input, so it takes the candidate's revision"
    );
    assert_eq!(block(&fixture, draft.id()).await, (None, None));
    fixture.finish().await;
}

/// Submit a draft as the clerk through the real route, under the ETag Get
/// answers.
async fn http_submit(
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
        &format!("{path}/submit"),
        &[("if-match", &etag), ("idempotency-key", idempotency)],
        Some(json!({})),
    )
    .await;
    (status, answer)
}

/// The input targets a Proposal stores, as `[record type, record id]` pairs.
async fn stored_input_targets(fixture: &client_http::ClientFixture, id: &str) -> Value {
    fixture
        .database
        .admin
        .query_one(
            "SELECT input_targets FROM registry_internal.registry_proposal_state
              WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(id).unwrap()],
        )
        .await
        .unwrap()
        .get(0)
}

/// Activation moves a draft to the candidate's revision without reading its
/// input, so Submit holds the stored input to the pattern Start would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_refuses_a_draft_whose_input_misses_the_candidate_pattern() {
    let source = registry_source(false);
    let mut candidate = source.clone();
    candidate["actions"]["correct-name"]["inputs"][1]["pattern"] = json!("^[0-9]+$");
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let record = create_target(&fixture.http, "pattern").await;
    let draft = start(&fixture.http, "correct-name", &record, "pattern").await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &candidate,
    )
    .await;
    let service = successor_service(&fixture, package.registry(), &identity);
    let (status, answer) = http_submit(service, draft.id(), "pattern-submit").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["code"], "request.invalid");
    assert!(
        answer.to_string().contains("/input/value"),
        "the refusal names the input: {answer}"
    );
    assert!(
        !answer.to_string().contains("After"),
        "the refusal does not repeat the value: {answer}"
    );
    assert_eq!(stored_state(&fixture, draft.id()).await.0, "draft");
    fixture.finish().await;
}

/// Submit saves the targets its input names under the current Action, so
/// what later reads check is what the submission froze.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_saves_the_targets_its_input_names() {
    let (fixture, _) = proposal_activation::start_over_published_package(
        &registry_source(false),
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let record = create_target(&fixture.http, "targets").await;
    let draft = start(&fixture.http, "correct-name", &record, "targets").await;
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET input_targets='[]'
              WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(draft.id()).unwrap()],
        )
        .await
        .unwrap();
    let service = successor_service(&fixture, &fixture.registry, &fixture.identity);
    let (status, answer) = http_submit(service, draft.id(), "targets-submit").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        stored_input_targets(&fixture, draft.id()).await,
        json!([["target", record]])
    );
    fixture.finish().await;
}

/// `correct-name` with an optional `related` reference to `record_type`, over
/// a registry that declares the `target` and `other` Record types.
fn with_related_input(record_type: &str) -> Value {
    let mut source = with_unwritten_type(&registry_source(false));
    source["recordTypes"]["other"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"jurisdiction","type":"string","required":true,"maximumLength":64,"classification":"internal"}));
    source["actions"]["correct-name"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"related","type":"reference","target":record_type,"required":false,"classification":"internal"}));
    let boundary = json!([{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]);
    let permissions = &mut source["accessProfiles"]["clerk"]["permissions"];
    if record_type == "other" {
        for grant in ["actions", "proposals"] {
            permissions[grant][0]["targets"]
                .as_array_mut()
                .unwrap()
                .push(json!({"recordType":"other","rowBoundaries":boundary}));
        }
    }
    permissions["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("related"));
    source
}

/// A reference input that points at another Record type after an activation
/// names a Record nobody checked. Submit recomputes the targets and refuses
/// the one Start would refuse, without saying why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn submit_refuses_a_draft_whose_reference_input_moved_to_a_type_without_that_record() {
    let (fixture, published) = proposal_activation::start_over_published_package(
        &with_related_input("target"),
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let record = create_target(&fixture.http, "moved").await;
    let related = create_target(&fixture.http, "moved-related").await;
    let initial = successor_service(&fixture, &fixture.registry, &fixture.identity);
    let (status, _, draft) = clerk_request(
        initial,
        "POST",
        "/v1/actions/correct-name/proposals",
        &[("idempotency-key", "moved-start")],
        Some(json!({"input":{"target":record,"value":"After","related":related}})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    let id = draft["id"].as_str().unwrap();
    let before = stored_input_targets(&fixture, id).await;
    assert!(before
        .as_array()
        .unwrap()
        .contains(&json!(["target", related])));

    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &with_related_input("other"),
    )
    .await;
    assert_eq!(stored_input_targets(&fixture, id).await, before);
    let service = successor_service(&fixture, package.registry(), &identity);
    let (status, answer) = http_submit(service, id, "moved-submit").await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "proposal.start-authority-refused");
    for hidden in [record.as_str(), related.as_str(), "fieldPath"] {
        assert!(
            !answer.to_string().contains(hidden),
            "the refusal names no cause: {answer}"
        );
    }
    assert_eq!(stored_state(&fixture, id).await.0, "draft");
    assert_eq!(
        stored_input_targets(&fixture, id).await,
        before,
        "the refused Submit rolls its target save back"
    );
    fixture.finish().await;
}

/// One gate decides for Apply, the automatic worker and the target row
/// policies: a carried submission is admitted only while it is not blocked
/// and a row of the active activation binds its exact frozen effects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_carried_submission_is_refused_by_apply_the_worker_and_the_row_policies() {
    let source = registry_source(true);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        earlier(&["correct-name"]),
    )
    .await;
    let (record, submitted) = submitted(&fixture.http, "correct-name", "gate").await;
    // A release that only computes the revision differently blocks nothing,
    // so no open Proposal asks for a person.
    let archive = published.predecessor();
    let (rebuilt, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &source,
    )
    .await;
    let request = apply_request(&fixture, &rebuilt, &archive);
    let plan = registry_breg::migration::plan_verified_package(request)
        .await
        .unwrap();
    let impacts: Vec<_> = plan
        .open_proposals
        .iter()
        .map(|impact| (impact.action_id.as_str(), impact.continues, impact.blocked))
        .collect();
    assert_eq!(impacts, [("correct-name", 1, 0)]);
    assert!(
        registry_breg::unattended::unattended_reasons(&plan, &rebuilt, Some(&archive))
            .iter()
            .all(|reason| reason.code != "breg.unattended.frozen-proposals-affected")
    );
    let (package, a2) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &permission_only(&source),
    )
    .await;
    let registry = package.registry();
    let id = submitted.id();
    let grant = system_grant_revision(registry, "correct-name");
    assert_eq!(carry_rows(&fixture, id, &a2.activation_id).await, 1);
    let observed = frozen(&fixture, id, &record).await;
    assert_eq!(caller_reads(&fixture, registry, &a2, &observed).await, 1);
    assert_eq!(
        system_reads(&fixture, registry, &a2, &observed, &grant).await,
        1
    );

    set_blocked(&fixture, id, Some("application-refused")).await;
    assert_eq!(
        caller_reads(&fixture, registry, &a2, &observed).await,
        0,
        "the caller Apply policy refuses a blocked submission despite its row"
    );
    assert_eq!(
        system_reads(&fixture, registry, &a2, &observed, &grant).await,
        0,
        "the system Apply policy refuses a blocked submission despite its row"
    );
    let service = successor_service(&fixture, registry, &a2);
    let (status, answer) = http_apply(service, id, "gate-blocked-apply").await;
    assert_refused(status, &answer, "Apply of a blocked carried submission");
    let mutations = audited_mutations(&fixture, Arc::new(registry.clone()), a2.clone(), audit());
    assert!(
        !mutations
            .run_automatic_proposal_once_for_test()
            .await
            .expect("the engine worker runs"),
        "the worker claims no blocked submission"
    );
    assert_eq!(stored_state(&fixture, id).await.0, "submitted");

    // Lifted, the block was the only refusal: the row admits the target.
    set_blocked(&fixture, id, None).await;
    assert_eq!(caller_reads(&fixture, registry, &a2, &observed).await, 1);
    // A row that binds other frozen effects admits nothing.
    let other_digest = "sha256:".to_owned() + &"e".repeat(64);
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE {LEDGER} SET effect_digest='{other_digest}'
                  WHERE proposal_id='{}' AND activation_id::text='{}'",
                observed.proposal_id, a2.activation_id
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        caller_reads(&fixture, registry, &a2, &observed).await,
        0,
        "a row for other frozen effects admits no caller read"
    );
    assert_eq!(
        system_reads(&fixture, registry, &a2, &observed, &grant).await,
        0,
        "a row for other frozen effects admits no system read"
    );
    let service = successor_service(&fixture, registry, &a2);
    let (status, answer) = http_apply(service, id, "gate-other-digest-apply").await;
    assert_refused(status, &answer, "Apply under a row for other effects");
    fixture.finish().await;
}

/// An Action with no required Review has no reviewer to read frozen work
/// through another mapping.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_review_context_carries_a_submission_that_needs_no_review() {
    let mut source = registry_source(false);
    source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"] =
        json!({"id":"review-name","fields":{"proposed":{"type":"input","input":"value"}}});
    let mut candidate = source.clone();
    candidate["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]["fields"]
        ["proposed"] = json!({"type":"input","input":"target"});
    let (fixture, id, package, identity) = carried_across(&source, &candidate).await;
    assert_carried(
        &fixture,
        &id,
        &package,
        &identity,
        "no Review is in progress",
    )
    .await;
    fixture.finish().await;
}

/// `source` whose `correct-name` sends its `blocked` events to a url
/// destination, which no activation in this suite binds.
fn notifying(source: &Value) -> Value {
    let mut source = source.clone();
    source["actions"]["correct-name"]["execution"]["proposal"]["hooks"] = json!([{
        "id":"notify-blocked","transitions":["blocked"],
        "handler":{"type":"url","destinationId":"observer"}
    }]);
    source
}

/// Change `record` through another Proposal, so a submission frozen against
/// its earlier revision no longer stands on it.
async fn edit_target(
    http: &client_http::ClientHttp,
    service: Arc<registry_breg::api::HttpService>,
    record: &str,
) {
    let draft = start(http, "correct-note", record, "edit").await;
    let edit = submit(http, &draft, "edit").await;
    let (status, answer) = http_apply(service, edit.id(), "edit-apply").await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["state"], "applied");
}

/// What a refused activation must leave as it was: the activation ledger and
/// the forced row security of the edited record table.
async fn activation_footprint(fixture: &client_http::ClientFixture) -> (Vec<String>, bool) {
    let admin = &fixture.database.admin;
    let activations = admin
        .query(
            "SELECT to_jsonb(m)::text FROM registry_internal.registry_migrations m ORDER BY 1",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    let forced = admin
        .query_one(
            "SELECT relforcerowsecurity FROM pg_class WHERE oid=to_regclass($1)",
            &[&format!(
                "registry_data.\"{}\"",
                fixture.registry.entities()["target"].physical_table
            )],
        )
        .await
        .unwrap()
        .get(0);
    (activations, forced)
}

/// A submission in a class the successor carries is blocked when its target
/// was edited after Submit. That block needs the event destination and the
/// recovery grants every other block needs, so apply refuses without them
/// before it changes anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_refuses_before_maintenance_to_block_a_submission_whose_target_was_edited() {
    use registry_breg::migration::MigrationError;
    use registry_breg::proposal_retention::{ProposalRecoveryGap, UnrecoverableProposals};
    let source = notifying(&registry_source(false));
    let mut unrecoverable = changed_action(&registry_source(false), "correct-name");
    unrecoverable["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] =
        json!(["get", "list", "edit", "submit", "apply"]);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (record, edited) = submitted(&fixture.http, "correct-name", "edited").await;
    edit_target(&fixture.http, fixture.service(), &record).await;
    let archive = published.predecessor();
    for (candidate, expected) in [
        (
            changed_action(&source, "correct-name"),
            MigrationError::BlockedProposalEventDestinationUnavailable(vec![
                "correct-name".to_owned()
            ]),
        ),
        (
            unrecoverable,
            MigrationError::ActiveProposalRecoveryUnavailable(vec![UnrecoverableProposals {
                action_id: "correct-name".to_owned(),
                open: 1,
                gap: ProposalRecoveryGap::NoRecoveryGrant,
            }]),
        ),
    ] {
        let (package, _published) = proposal_activation::publish_successor(
            &fixture,
            &fixture.registry,
            &fixture.identity,
            archive.migration_baseline(),
            &candidate,
        )
        .await;
        let before = activation_footprint(&fixture).await;
        fixture
            .database
            .provision_policy_roles(package.registry())
            .await;
        assert_eq!(
            registry_breg::migration::apply_verified_package(apply_request(
                &fixture, &package, &archive
            ))
            .await,
            Err(expected)
        );
        assert_eq!(active_identity(&fixture).await, fixture.identity);
        assert_eq!(activation_footprint(&fixture).await, before);
        assert_eq!(block(&fixture, edited.id()).await, (None, None));
    }
    fixture.finish().await;
}

/// A role change reads no target Record: a carried submission whose target was
/// edited stays carried with its Review.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_keeps_a_carried_submission_whose_target_was_edited() {
    let mut source = notifying(&registry_source(false));
    source["reviewAuthorities"] =
        json!({"local-review":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    source["actions"]["correct-name"]["execution"]["proposal"]["review"] = json!({
        "type":"required","authority":"local-review","source":"proposal-carry-ledger",
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}
    });
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        with_undecided_review,
        None,
    )
    .await;
    let (record, carried) = submitted(&fixture.http, "correct-name", "carried").await;
    let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &changed_action(&source, "correct-name"),
    )
    .await;
    assert_carried(&fixture, carried.id(), &package, &active, "nothing moved").await;
    let service = successor_service(&fixture, package.registry(), &active);
    let http =
        client_http::ClientHttp::start(registry_breg::api::router(service.clone()), claims()).await;
    edit_target(&http, service, &record).await;
    drop(http);
    // Every activation stamps `updated_at` on the submissions it carries.
    let workflow = || async {
        let row = fixture
            .database
            .admin
            .query_one(
                "SELECT (to_jsonb(s)-'updated_at')::text,
                        (SELECT to_jsonb(h)::text
                           FROM registry_internal.registry_proposal_review_submissions h
                          WHERE h.proposal_id=s.proposal_id),
                        (SELECT count(*) FROM registry_internal.registry_outbox
                          WHERE event_type='proposal.blocked')
                   FROM registry_internal.registry_proposal_state s WHERE s.proposal_id=$1",
                &[&uuid::Uuid::parse_str(carried.id()).unwrap()],
            )
            .await
            .unwrap();
        let review = row.get::<_, Option<String>>(1).expect("a stored Review");
        (row.get::<_, String>(0), review, row.get::<_, i64>(2))
    };
    let before = workflow().await;
    assert_eq!(before.2, 0);
    let reactivated =
        proposal_activation::reactivate_for_role_change(&fixture, &package, &active).await;
    assert_carried(
        &fixture,
        carried.id(),
        &package,
        &reactivated,
        "a role change blocks no open Proposal",
    )
    .await;
    assert_eq!(
        workflow().await,
        before,
        "the Proposal and its Review are untouched and no event is recorded"
    );
    // Neither does an activation that only installs the row policies again.
    let repaired = proposal_activation::repair_row_policy(&fixture, &package, &reactivated).await;
    assert_carried(
        &fixture,
        carried.id(),
        &package,
        &repaired,
        "a repair of the row policies blocks no open Proposal",
    )
    .await;
    assert_eq!(workflow().await, before);
    fixture.finish().await;
}

/// A role change blocks a submission this release cannot evaluate, and asks
/// the operator to accept that as any other activation does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_asks_before_it_blocks_a_submission_it_cannot_evaluate() {
    use registry_breg::migration::MigrationError;
    let source = registry_source(false);
    let (fixture, id, package, active) =
        carried_across(&source, &changed_action(&source, "correct-name")).await;
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_submissions
                SET snapshot=jsonb_set(snapshot,'{evaluationContract}','2')
              WHERE proposal_id=$1",
            &[&uuid::Uuid::parse_str(&id).unwrap()],
        )
        .await
        .unwrap();
    let refused = proposal_activation::change_roles(&fixture, &package, &active, 0).await;
    let Err(MigrationError::OpenWorkBlocked(refused)) = refused else {
        panic!("the role change blocked open work unasked: {refused:?}");
    };
    assert_eq!(
        refused.proposals,
        std::collections::BTreeMap::from([("evaluation-contract-retired".to_owned(), 1)])
    );
    assert_eq!(active_identity(&fixture).await, active);
    assert_eq!(block(&fixture, &id).await, (None, None));
    proposal_activation::change_roles(&fixture, &package, &active, 1)
        .await
        .expect("the accepted count applies");
    assert_blocked(&fixture, &id, "evaluation-contract-retired").await;
    fixture.finish().await;
}

/// Apply is the backstop for what a role change leaves carried: it writes at
/// the target revision Submit froze, with no authored guard to say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_after_a_role_change_refuses_a_submission_whose_target_was_edited() {
    let source = with_guards(&registry_source(false), json!([]));
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (record, carried) = submitted(&fixture.http, "correct-name", "carried").await;
    let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &changed_action(&source, "correct-name"),
    )
    .await;
    let service = successor_service(&fixture, package.registry(), &active);
    let http =
        client_http::ClientHttp::start(registry_breg::api::router(service.clone()), claims()).await;
    edit_target(&http, service, &record).await;
    drop(http);
    let reactivated =
        proposal_activation::reactivate_for_role_change(&fixture, &package, &active).await;
    assert_carried(&fixture, carried.id(), &package, &reactivated, "still open").await;
    let stored = || async {
        fixture
            .database
            .admin
            .query_one(
                &format!(
                    "SELECT to_jsonb(r)::text FROM registry_data.\"{}\" r WHERE record_id=$1",
                    package.registry().entities()["target"].physical_table
                ),
                &[&uuid::Uuid::parse_str(&record).unwrap()],
            )
            .await
            .unwrap()
            .get::<_, String>(0)
    };
    let before = stored().await;
    let service = successor_service(&fixture, package.registry(), &reactivated);
    let (status, answer) = http_apply(service, carried.id(), "edited-after-role-change").await;
    assert_refused(status, &answer, "the target moved past the frozen revision");
    assert_eq!(
        block(&fixture, carried.id()).await.0.as_deref(),
        Some("application-rebase")
    );
    assert_eq!(stored().await, before, "the refused Apply wrote nothing");
    fixture.finish().await;
}

/// An activation blocks open work only when the operator accepted it. An
/// apply that finds more than the accepted count refuses with its own count
/// and changes nothing, also when the number rose after the plan.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_refuses_to_block_more_open_work_than_the_operator_accepted() {
    use registry_breg::migration::MigrationError;
    use registry_breg::open_work_report::{blocked_open_work, OpenWorkBlocked};
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, first) = submitted(&fixture.http, "correct-name", "first").await;
    let archive = published.predecessor();
    let (package, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &proposal_activation::stating(&guarded(&source), "correct-name", "resubmit"),
    )
    .await;
    let plan = || async {
        let plan = registry_breg::migration::plan_verified_package(apply_request(
            &fixture, &package, &archive,
        ))
        .await
        .expect("a plan reports blocks and refuses nothing");
        blocked_open_work(&plan.open_proposals, &plan.open_import_runs)
    };
    let apply = |accepted| {
        registry_breg::migration::apply_verified_package(
            apply_request(&fixture, &package, &archive).with_accepted_blocks(accepted),
        )
    };
    let refused = |accepted, blocked| {
        Err(MigrationError::OpenWorkBlocked(OpenWorkBlocked {
            accepted,
            proposals: std::collections::BTreeMap::from([(
                "statement-resubmit".to_owned(),
                blocked,
            )]),
            proposals_that_may_be_blocked: 0,
            import_runs: 0,
        }))
    };
    assert_eq!(plan().await, 1);
    let before = activation_footprint(&fixture).await;
    assert_eq!(apply(0).await, refused(0, 1));
    let (_, second) = submitted(&fixture.http, "correct-name", "second").await;
    assert_eq!(
        apply(1).await,
        refused(1, 2),
        "the count the plan gave no longer covers the open work"
    );
    assert_eq!(active_identity(&fixture).await, fixture.identity);
    assert_eq!(activation_footprint(&fixture).await, before);
    for proposal in [&first, &second] {
        assert_eq!(block(&fixture, proposal.id()).await, (None, None));
    }
    assert_eq!(plan().await, 2);
    apply(2).await.expect("the accepted count applies");
    for proposal in [&first, &second] {
        assert_blocked(&fixture, proposal.id(), "statement-resubmit").await;
    }
    fixture.finish().await;
}

/// Apply builds added indexes while the registry serves, before it takes the
/// lock. The operator's count is checked before that build, so a refused apply
/// leaves no index behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_refuses_unaccepted_blocks_before_it_builds_an_index() {
    use registry_breg::migration::{IndexPreparationEvent, IndexPreparationStatus, MigrationError};
    use std::sync::Mutex;
    let source = registry_source(false);
    let mut candidate = guarded(&source);
    candidate["recordTypes"]["target"]["indexes"] = json!([{"id":"by-name","fields":["name"]}]);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, open) = submitted(&fixture.http, "correct-name", "open").await;
    let archive = published.predecessor();
    let (package, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &proposal_activation::stating(&candidate, "correct-name", "resubmit"),
    )
    .await;
    let index = package.registry().physical_names().entities["target"].indexes["by-name"].clone();
    let plan = registry_breg::migration::plan_verified_package(apply_request(
        &fixture, &package, &archive,
    ))
    .await
    .expect("a plan reports blocks and refuses nothing");
    assert!(
        plan.prepared_indexes.iter().any(|planned| {
            planned.index_name.ends_with(index.as_str())
                && planned.status == IndexPreparationStatus::ToBuild
        }),
        "apply builds the index before the activation: {:?}",
        plan.prepared_indexes
    );

    let events = Arc::new(Mutex::new(Vec::new()));
    let apply = |accepted| {
        let events = Arc::clone(&events);
        registry_breg::migration::apply_verified_package(
            apply_request(&fixture, &package, &archive)
                .with_accepted_blocks(accepted)
                .with_index_preparation_observer(Arc::new(move |event| {
                    events.lock().unwrap().push(event);
                })),
        )
    };
    // Whether the index is there and valid, and how many indexes the ledger
    // says a preparation started.
    let indexes = || async {
        let row = fixture
            .database
            .admin
            .query_one(
                "SELECT (SELECT x.indisvalid FROM pg_catalog.pg_index x
                           JOIN pg_catalog.pg_class i ON i.oid=x.indexrelid
                          WHERE i.relname=$1),
                        (SELECT count(*) FROM registry_internal.registry_prepared_indexes)",
                &[&index],
            )
            .await
            .unwrap();
        (row.get::<_, Option<bool>>(0), row.get::<_, i64>(1))
    };
    let before = activation_footprint(&fixture).await;
    let refused = apply(0).await;
    let Err(MigrationError::OpenWorkBlocked(refused)) = refused else {
        panic!("the apply blocked open work unasked: {refused:?}");
    };
    assert_eq!((refused.accepted, refused.blocked()), (0, 1));
    assert_eq!(*events.lock().unwrap(), Vec::new(), "no build was started");
    assert_eq!(indexes().await, (None, 0));
    assert_eq!(
        active_identity(&fixture).await,
        fixture.identity,
        "the earlier package is active and no maintenance is under way"
    );
    assert_eq!(activation_footprint(&fixture).await, before);
    assert_eq!(block(&fixture, open.id()).await, (None, None));
    create_target(&fixture.http, "still-serving").await;

    apply(1).await.expect("the accepted count applies");
    assert!(
        events.lock().unwrap().iter().any(|event| matches!(
            event,
            IndexPreparationEvent::Building { index_name, .. } if index_name.ends_with(index.as_str())
        )),
        "the accepted apply built the index before the activation"
    );
    assert_eq!(indexes().await.0, Some(true));
    assert_ne!(active_identity(&fixture).await, fixture.identity);
    assert_blocked(&fixture, open.id(), "statement-resubmit").await;
    fixture.finish().await;
}

/// The apply report counts the block activation makes for an edited target.
/// The package did not cause that block, so apply asks nobody to accept it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_apply_report_counts_a_submission_whose_target_was_edited_as_blocked() {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (record, edited) = submitted(&fixture.http, "correct-name", "edited").await;
    edit_target(&fixture.http, fixture.service(), &record).await;
    let (_, untouched) = submitted(&fixture.http, "correct-name", "untouched").await;
    let archive = published.predecessor();
    let (package, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &changed_action(&source, "correct-name"),
    )
    .await;
    fixture
        .database
        .provision_policy_roles(package.registry())
        .await;
    let registry_breg::migration::ApplyOutcome::Activated(applied) =
        registry_breg::migration::apply_verified_package_with_report(apply_request(
            &fixture, &package, &archive,
        ))
        .await
        .expect("the successor activates")
    else {
        panic!("a successor is an activation");
    };
    assert_blocked(&fixture, edited.id(), "target-changed").await;
    assert_eq!(block(&fixture, untouched.id()).await, (None, None));
    let report = &applied.open_proposals[0];
    assert_eq!(report.action_id, "correct-name");
    assert_eq!((report.continues, report.blocked), (1, 1));
    assert!(report.oldest_blocked_at.is_some());
    assert_eq!(
        report.blocked_by_detail,
        std::collections::BTreeMap::from([("target-changed".to_owned(), 1)])
    );
    fixture.finish().await;
}

/// A role change runs no guard, so a Proposal blocked before it does not
/// refuse it, even when the active package grants no recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_is_admitted_beside_a_proposal_the_application_blocked() {
    let mut source = registry_source(false);
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] =
        json!(["get", "list", "edit", "submit", "apply"]);
    let (fixture, id, package, active) =
        carried_across(&source, &changed_action(&source, "correct-name")).await;
    set_blocked(&fixture, &id, Some("application-rebase")).await;
    proposal_activation::reactivate_for_role_change(&fixture, &package, &active).await;
    assert_eq!(
        block(&fixture, &id).await.0.as_deref(),
        Some("application-rebase")
    );
    fixture.finish().await;
}

/// `candidate` whose reviewed migration rewrites `field` of every
/// `record_type` row, covering the change of that field's API name to
/// `api_name`: a value rewrite the contract admits without a shape change.
fn rewriting(
    fixture: &client_http::ClientFixture,
    candidate: &Value,
    record_type: &str,
    field: &str,
    api_name: &str,
) -> Value {
    let entity = &fixture.registry.entities()[record_type];
    let column = &entity.fields[field].physical_name;
    let sql = format!(
        "UPDATE registry_data.\"{}\" SET \"{column}\" = 'migrated' \
         WHERE \"{column}\" IS DISTINCT FROM 'migrated'",
        entity.physical_table
    );
    let mut candidate = candidate.clone();
    let member = candidate["recordTypes"][record_type]["fields"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|member| member["id"] == field)
        .unwrap();
    member["apiName"] = json!(api_name);
    proposal_activation::migrating(&candidate, record_type, field, &sql)
}

/// `source` with no profile left to Rebase, revise, retry or cancel a
/// `correct-name` Proposal.
fn without_recovery(source: &Value) -> Value {
    let mut source = source.clone();
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] =
        json!(["get", "list", "edit", "submit", "apply"]);
    source
}

async fn record_revision(fixture: &client_http::ClientFixture, record: &str) -> i64 {
    fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT record_revision FROM registry_data.\"{}\" WHERE record_id::text=$1",
                fixture.registry.entities()["target"].physical_table
            ),
            &[&record],
        )
        .await
        .unwrap()
        .get(0)
}

/// A reviewed migration may rewrite a record a submission patches, and
/// activation then blocks that submission `target-changed`. The guard runs
/// before the migrations, so it counts the submission as blocked whenever a
/// reviewed data step writes its target's Record type: `plan` and `apply`
/// refuse a candidate that leaves its Action without recovery, before
/// maintenance and before the migration runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_and_apply_refuse_a_reviewed_rewrite_of_a_carried_target_without_recovery() {
    use registry_breg::migration::MigrationError;
    use registry_breg::proposal_retention::{ProposalRecoveryGap, UnrecoverableProposals};
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (record, carried) = submitted(&fixture.http, "correct-name", "carried").await;
    let candidate = rewriting(
        &fixture,
        &without_recovery(&changed_action(&source, "correct-name")),
        "target",
        "note",
        "remark",
    );
    let archive = published.predecessor();
    let (package, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &candidate,
    )
    .await;
    let expected =
        MigrationError::ActiveProposalRecoveryUnavailable(vec![UnrecoverableProposals {
            action_id: "correct-name".to_owned(),
            open: 1,
            gap: ProposalRecoveryGap::NoRecoveryGrant,
        }]);
    let before = activation_footprint(&fixture).await;
    fixture
        .database
        .provision_policy_roles(package.registry())
        .await;
    let revision = record_revision(&fixture, &record).await;
    assert_eq!(
        registry_breg::migration::plan_verified_package(apply_request(
            &fixture, &package, &archive
        ))
        .await
        .map(|_| ()),
        Err(expected.clone())
    );
    assert_eq!(
        registry_breg::migration::apply_verified_package(apply_request(
            &fixture, &package, &archive
        ))
        .await,
        Err(expected)
    );
    assert_eq!(active_identity(&fixture).await, fixture.identity);
    assert_eq!(activation_footprint(&fixture).await, before);
    assert_eq!(record_revision(&fixture, &record).await, revision);
    assert_eq!(block(&fixture, carried.id()).await, (None, None));
    fixture.finish().await;
}

/// The same rewrite with a candidate that keeps a recovery grant activates
/// once the operator accepted it: the migration moves the target and
/// activation blocks the submission `target-changed`. `plan` runs no
/// migration, so it answers that the submission may be blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reviewed_rewrite_of_a_carried_target_blocks_it_when_recovery_remains() {
    let source = registry_source(false);
    rewrite_blocks_once_accepted(&source, &changed_action(&source, "correct-name"), 1).await;
}

/// The rewrite moves the target of a submission on an Action the package
/// leaves unchanged as well, so it asks for that one too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reviewed_rewrite_blocks_a_submission_on_an_unchanged_action_once_accepted() {
    let source = registry_source(false);
    rewrite_blocks_once_accepted(&source, &source, 0).await;
}

/// Submit under `source`, then apply `candidate` with a migration that
/// rewrites the submission's target. `continues` is what the plan counts as
/// carried to another revision.
async fn rewrite_blocks_once_accepted(source: &Value, candidate: &Value, continues: u64) {
    use registry_breg::migration::{MigrationError, ACTIVATION_AUDIT_SCHEMA};
    let (fixture, published) = proposal_activation::start_over_published_package(
        source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (record, carried) = submitted(&fixture.http, "correct-name", "carried").await;
    let candidate = rewriting(&fixture, candidate, "target", "note", "remark");
    let archive = published.predecessor();
    let (package, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &candidate,
    )
    .await;
    let revision = record_revision(&fixture, &record).await;
    let plan = registry_breg::migration::plan_verified_package(apply_request(
        &fixture, &package, &archive,
    ))
    .await
    .unwrap();
    assert_eq!(
        plan.open_proposals
            .iter()
            .map(|impact| {
                (
                    impact.action_id.as_str(),
                    impact.continues,
                    impact.blocked,
                    impact.may_be_blocked,
                )
            })
            .collect::<Vec<_>>(),
        [("correct-name", continues, 0, 1)]
    );
    assert_eq!(
        plan.open_proposals[0].may_be_blocked_by_record_type,
        [("target".to_owned(), 1)].into(),
        "the plan names the Record type the migration rewrites"
    );
    assert_eq!(
        registry_breg::open_work_report::blocked_open_work(
            &plan.open_proposals,
            &plan.open_import_runs
        ),
        1,
        "the count the operator accepts includes what may be blocked"
    );
    let before = activation_footprint(&fixture).await;
    let refused = registry_breg::migration::apply_verified_package(apply_request(
        &fixture, &package, &archive,
    ))
    .await;
    let Err(MigrationError::OpenWorkBlocked(refused)) = refused else {
        panic!("the migration moved a target unasked: {refused:?}");
    };
    assert_eq!(refused.blocked(), 1);
    assert_eq!(activation_footprint(&fixture).await, before);
    assert_eq!(record_revision(&fixture, &record).await, revision);
    assert_eq!(block(&fixture, carried.id()).await, (None, None));

    let registry_breg::migration::ApplyOutcome::Activated(applied) =
        registry_breg::migration::apply_verified_package_with_report(
            apply_request(&fixture, &package, &archive).with_accepted_blocks(1),
        )
        .await
        .expect("the accepted count applies")
    else {
        panic!("a successor is an activation");
    };
    let active = applied.identity;
    assert_eq!(
        json!(applied.blocked_open_work),
        json!({"proposals": {"target-changed": 1}, "importRuns": 0}),
        "the report says what was blocked, not what might be"
    );
    assert_eq!(record_revision(&fixture, &record).await, revision + 1);
    assert_blocked(&fixture, carried.id(), "target-changed").await;
    let activation = fixture
        .database
        .activation_audit_entries()
        .into_iter()
        .filter(|entry| {
            entry["schema"] == ACTIVATION_AUDIT_SCHEMA
                && entry["record"]["activationId"] == active.activation_id.as_str()
        })
        .collect::<Vec<_>>();
    let [request, response] = activation.as_slice() else {
        panic!("one request and one response: {activation:?}");
    };
    assert_eq!(request["record"]["acceptedBlocks"], 1);
    assert_eq!(request["record"].get("blockedOpenWork"), None);
    assert_eq!(response["record"]["outcome"], "applied");
    assert_eq!(response["record"]["acceptedBlocks"], 1);
    assert_eq!(
        response["record"]["blockedOpenWork"],
        json!({"proposals": {"target-changed": 1}, "importRuns": 0})
    );
    fixture.finish().await;
}

/// A package that rewrites two Record types counts a submission under each
/// type it changes, and once in the total.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_plan_counts_open_submissions_by_each_record_type_a_package_rewrites() {
    // The package renames and rewrites `memo` in both types. No Action sets it.
    let memo = json!({"id":"memo","type":"string","required":false,"maximumLength":64,"classification":"internal"});
    let mut source = registry_source(false);
    source["recordTypes"]["target"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(memo.clone());
    source["recordTypes"]["office"] = json!({
        "primaryDataset":"directory",
        "route":"offices",
        "mutationMode":"mutable",
        "fields":[
            {"id":"label","type":"string","required":true,"maximumLength":64,"classification":"internal"},
            memo
        ]
    });
    // `correct-name` changes its target and an office, `correct-note` its
    // target alone.
    let action = &mut source["actions"]["correct-name"];
    action["inputs"].as_array_mut().unwrap().push(json!({
        "id":"office","type":"reference","target":"office","required":true,"classification":"internal"
    }));
    action["commitGuards"]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"input":"office","revision":"unchanged"}));
    action["plan"]["effects"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"office-label",
            "target":{"fromInput":"office"},
            "operation":"patch",
            "set":{"label":{"fromInput":"value"}}
        }));
    let office_target = json!({"recordType":"office","rowBoundaries":"unrestricted"});
    let permissions = &mut source["accessProfiles"]["clerk"]["permissions"];
    permissions["records"].as_array_mut().unwrap().push(json!({
        "recordType":"office","operations":["create","get"],
        "readableFields":["label"],"writableFields":["label"],
        "rowBoundaries":"unrestricted"
    }));
    for grant in ["actions", "proposals"] {
        permissions[grant][0]["targets"]
            .as_array_mut()
            .unwrap()
            .push(office_target.clone());
    }
    permissions["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("office"));

    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let metadata = fixture
        .http
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.office.create", "clerk")
        .unwrap()
    else {
        panic!("office create route must be direct");
    };
    let office = fixture
        .http
        .client
        .create_record(
            &create,
            &BRegCreateRequest::new(map(json!({"label":"Before"}))).unwrap(),
            &key("office-record"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id;
    let target = create_target(&fixture.http, "both").await;
    let both = metadata
        .value
        .select_action("correct-name", "clerk")
        .unwrap();
    let input = BRegActionInvocationRequest::new(
        &both,
        map(json!({"target":target,"office":office,"value":"After"})),
        None,
    )
    .unwrap();
    let draft = fixture
        .http
        .client
        .start_proposal(&both, &input, &key("both-start"))
        .await
        .unwrap()
        .value;
    submit(&fixture.http, &draft, "both").await;
    submitted(&fixture.http, "correct-note", "target-only").await;

    let candidate = rewriting(&fixture, &source, "office", "memo", "remark");
    let candidate = rewriting(&fixture, &candidate, "target", "memo", "remark");
    let archive = published.predecessor();
    let (package, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &candidate,
    )
    .await;
    let plan = registry_breg::migration::plan_verified_package(apply_request(
        &fixture, &package, &archive,
    ))
    .await
    .unwrap();
    assert_eq!(
        plan.open_proposals
            .iter()
            .map(|impact| (
                impact.action_id.as_str(),
                impact.may_be_blocked,
                json!(impact.may_be_blocked_by_record_type),
            ))
            .collect::<Vec<_>>(),
        [
            ("correct-name", 1, json!({"office": 1, "target": 1})),
            ("correct-note", 1, json!({"target": 1})),
        ]
    );
    fixture.finish().await;
}

/// A reviewed rewrite of a Record type no open submission patches is no
/// reason to refuse: the candidate leaves the Action without recovery, and
/// the submission carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reviewed_rewrite_of_another_record_type_carries_the_submission() {
    let mut source = registry_source(false);
    source["recordTypes"]["office"] = json!({
        "primaryDataset":"directory",
        "route":"offices",
        "mutationMode":"mutable",
        "fields":[
            {"id":"label","type":"string","required":true,"maximumLength":64,"classification":"internal"}
        ]
    });
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (record, carried) = submitted(&fixture.http, "correct-name", "carried").await;
    let candidate = rewriting(
        &fixture,
        &without_recovery(&changed_action(&source, "correct-name")),
        "office",
        "label",
        "title",
    );
    let archive = published.predecessor();
    let (package, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &candidate,
    )
    .await;
    let revision = record_revision(&fixture, &record).await;
    fixture
        .database
        .provision_policy_roles(package.registry())
        .await;
    let plan = registry_breg::migration::plan_verified_package(apply_request(
        &fixture, &package, &archive,
    ))
    .await
    .unwrap();
    assert!(plan
        .open_proposals
        .iter()
        .all(|impact| impact.may_be_blocked == 0));
    registry_breg::migration::apply_verified_package(apply_request(&fixture, &package, &archive))
        .await
        .unwrap();
    assert_eq!(record_revision(&fixture, &record).await, revision);
    assert_eq!(block(&fixture, carried.id()).await, (None, None));
    fixture.finish().await;
}

/// Run `first` until it waits for the submission's state row, then `second`
/// until it waits as well or ends, and let the row go.
async fn queued<A, B>(
    fixture: &client_http::ClientFixture,
    id: &str,
    first: impl std::future::Future<Output = A>,
    second: impl std::future::Future<Output = B>,
) -> (A, B) {
    let (mut holder, task) = fixture.database.connect_migration().await;
    let held = holder.transaction().await.unwrap();
    held.query_one(
        "SELECT 1 FROM registry_internal.registry_proposal_state WHERE proposal_id=$1 FOR UPDATE",
        &[&uuid::Uuid::parse_str(id).unwrap()],
    )
    .await
    .unwrap();
    let waiting = || async {
        fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM pg_catalog.pg_stat_activity
                  WHERE datname=current_database() AND wait_event_type='Lock'",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    let (blocked, ended) = (Cell::new(false), Cell::new(false));
    let second = async {
        while !blocked.get() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let answer = second.await;
        ended.set(true);
        answer
    };
    let release = async {
        // An activation prepares for a while before it reaches the row.
        tokio::time::timeout(Duration::from_secs(30), async {
            while waiting().await < 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the first one waits for the submission");
        blocked.set(true);
        tokio::time::timeout(LOCK_TIMEOUT / 2, async {
            while !ended.get() && waiting().await < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the second one waits or ends while the first one waits");
        held.commit().await.unwrap();
    };
    let (first, second, ()) = tokio::join!(first, second, release);
    drop(holder);
    task.abort();
    (first, second)
}

/// An official applies a Proposal while an operator activates a package. The
/// one that reaches the submission first decides: an Apply that got there
/// commits before the activation, and one behind it writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_apply_racing_an_activation_commits_before_it_or_not_at_all() {
    for apply_first in [true, false] {
        let source = registry_source(false);
        let (fixture, published) = proposal_activation::start_over_published_package(
            &source,
            claims(),
            |mutations| mutations,
            None,
        )
        .await;
        let (record, proposal) = submitted(&fixture.http, "correct-name", "raced").await;
        let archive = published.predecessor();
        let (package, _published) = proposal_activation::publish_successor(
            &fixture,
            &fixture.registry,
            &fixture.identity,
            archive.migration_baseline(),
            &changed_action(&source, "correct-name"),
        )
        .await;
        let revision = record_revision(&fixture, &record).await;
        let service = successor_service(&fixture, &fixture.registry, &fixture.identity);
        let path = format!("/v1/proposals/{}", proposal.id());
        let (_, headers, observed) = clerk_request(service.clone(), "GET", &path, &[], None).await;
        let etag = headers["etag"].to_str().unwrap().to_owned();
        let apply_path = format!("{path}/apply");
        let request_headers = [
            ("if-match", etag.as_str()),
            ("idempotency-key", "raced-apply"),
        ];
        let apply = clerk_request(
            service.clone(),
            "POST",
            &apply_path,
            &request_headers,
            Some(json!({
                "submissionVersion": observed["submissionVersion"],
                "effectDigest": observed["effectDigest"],
            })),
        );
        let activate = registry_breg::migration::apply_verified_package(apply_request(
            &fixture, &package, &archive,
        ));
        let ((status, _, answer), activated) = if apply_first {
            queued(&fixture, proposal.id(), apply, activate).await
        } else {
            let (activated, applied) = queued(&fixture, proposal.id(), activate, apply).await;
            (applied, activated)
        };
        let active = activated.expect("the activation succeeds in either order");
        let (state, _, blocked) = stored_state(&fixture, proposal.id()).await;
        let written = record_revision(&fixture, &record).await - revision;
        if apply_first {
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!((state.as_str(), blocked, written), ("applied", None, 1));
        } else {
            // The process that serves the replaced package answers no more.
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
            assert_eq!(answer["code"], "service.unavailable", "{answer}");
            assert_eq!((state.as_str(), blocked, written), ("submitted", None, 0));
            assert_carried(
                &fixture,
                proposal.id(),
                &package,
                &active,
                "the submission continues under the package",
            )
            .await;
            // A process that serves the new package applies it.
            let service = successor_service(&fixture, package.registry(), &active);
            let (status, answer) = http_apply(service, proposal.id(), "after-activation").await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!(record_revision(&fixture, &record).await, revision + 1);
        }
        fixture.finish().await;
    }
}

/// Two operators run the same apply at once. One activates the package and
/// blocks the submission once. The other is told that an apply is under way
/// and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_operators_applying_at_once_activate_and_block_once() {
    let source = registry_source(false);
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        |mutations| mutations,
        None,
    )
    .await;
    let (_, proposal) = submitted(&fixture.http, "correct-name", "blocked-once").await;
    let archive = published.predecessor();
    let (package, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &proposal_activation::stating(&guarded(&source), "correct-name", "resubmit"),
    )
    .await;
    let written = || async {
        let row = fixture
            .database
            .admin
            .query_one(
                "SELECT (SELECT count(*) FROM registry_internal.registry_migrations
                          WHERE outcome='applied'),
                        (SELECT workflow_revision FROM registry_internal.registry_proposal_state
                          WHERE proposal_id=$1)",
                &[&uuid::Uuid::parse_str(proposal.id()).unwrap()],
            )
            .await
            .unwrap();
        (row.get::<_, i64>(0), row.get::<_, i64>(1))
    };
    let (activations, revision) = written().await;
    let apply = || {
        registry_breg::migration::apply_verified_package(
            apply_request(&fixture, &package, &archive).with_accepted_blocks(1),
        )
    };
    let (first, second) = queued(&fixture, proposal.id(), apply(), apply()).await;
    let active = first.expect("the first apply activates the package");
    assert_eq!(
        second,
        Err(registry_breg::migration::MigrationError::PreparationInProgress)
    );
    assert_eq!(active_identity(&fixture).await, active);
    assert_blocked(&fixture, proposal.id(), "statement-resubmit").await;
    assert_eq!(written().await, (activations + 1, revision + 1));
    fixture.finish().await;
}
