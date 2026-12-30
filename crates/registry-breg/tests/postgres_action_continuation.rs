// SPDX-License-Identifier: Apache-2.0
//! The earlier register revisions a prepared Action call may continue from.
//! Each activation writes them for the package it replaces, in the
//! transaction that makes the target active. A repeated call whose answer was
//! lost before that activation gets its first answer.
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
use carry_fixture::{
    claims, clerk_request, create_target, registry_source, revision, successor_service,
};
use client_http::ClientFixture;
use proposal_activation::{EarlierSchema, PublishedPackage};

use axum::http::StatusCode;
use registry_breg::api::HttpService;
use registry_breg::migration::{
    apply_verified_package, plan_verified_package, ActivationDeployment, ApplyPrecondition,
    ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest, MigrationError,
    ReviewedMigrationFaultPoint,
};
use registry_breg::migration_reconcile::{
    reconcile_failed_migration, ReconcileActiveCatalog, ReconcileAudit, ReconcileOutcome,
    ReconcileRequest, ReconcileTimeouts,
};
use registry_breg::package::VerifiedPackage;
use registry_breg::postgres::{
    catalog_drift_objects, verify_catalog_identity_for_catalog, ExpectedManagedCatalog,
    ExpectedRegistryIdentity, PostgresKernelError,
};
use registry_breg::CompiledRegistry;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const TABLE: &str = "registry_internal.registry_action_continuations";
/// The release before the table.
const V062: EarlierSchema<'static> = EarlierSchema {
    release: "0.62.0",
    undo: "DROP TABLE registry_internal.registry_action_continuations",
};
const ACTIONS: [&str; 3] = ["correct-name", "correct-note", "register-target"];

/// The two Proposal Actions of the carry fixture, and one that creates a
/// target at once.
fn source() -> Value {
    let mut source = registry_source(false);
    source["actions"]["register-target"] = json!({
        "execution": {"mode": "immediate"},
        "inputs": [{"id": "name", "type": "string", "required": true, "maximumLength": 64,
            "classification": "internal"}],
        "plan": {"type": "fixed", "effects": [{"id": "registered",
            "target": {"recordType": "target"}, "operation": "create",
            "set": {"name": {"fromInput": "name"}, "note": {"value": "New"},
                "jurisdiction": {"value": "zone-a"}}}]}
    });
    source["accessProfiles"]["clerk"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"action": "register-target", "operations": ["invoke"],
            "results": ["registered"],
            "targets": [{"recordType": "target", "rowBoundaries": [
                {"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}]}]}),
        );
    source
}

/// The register serving [`source`] from its first package.
async fn first_package() -> (ClientFixture, PublishedPackage) {
    proposal_activation::start_over_published_package(
        &source(),
        claims(),
        |mutations| mutations,
        None,
    )
    .await
}

/// `source` whose target has the optional fields `ids`, which nothing reads.
fn with_optional_fields(source: &Value, ids: &[&str]) -> Value {
    let mut source = source.clone();
    source["recordTypes"]["target"]["fields"]
        .as_array_mut()
        .unwrap()
        .extend(ids.iter().map(|id| {
            json!({"id": id, "type": "string", "maximumLength": 64,
                "classification": "internal"})
        }));
    source
}

/// `source` whose target has the optional field `id`, filled by an optional
/// input of the Action that creates a target.
fn with_optional_input(source: &Value, id: &str) -> Value {
    let mut source = with_optional_fields(source, &[id]);
    let action = &mut source["actions"]["register-target"];
    action["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id": id, "type": "string", "maximumLength": 64,
            "classification": "internal"}));
    action["plan"]["effects"][0]["set"][id] = json!({"fromInput": id});
    source
}

/// One stored entry: the register revision, the revision of the Action in it,
/// and the fields added since.
type Entry = (String, String, Value);

/// The entry a register leaves for `action` once `added` followed it.
fn entry(registry: &CompiledRegistry, action: &str, added: &[&str]) -> Entry {
    (
        registry.revision().to_owned(),
        revision(registry, action),
        json!({"target": added}),
    )
}

/// The list of `active` for `action`, newest first. No row of another
/// activation may be left.
async fn list(
    fixture: &ClientFixture,
    active: &ExpectedRegistryIdentity,
    action: &str,
) -> Vec<Entry> {
    let rows = fixture
        .database
        .admin
        .query(
            &format!(
                "SELECT activation_id::text, profile_id, ordinal::int,
                        registry_revision, action_revision, added_fields
                   FROM {TABLE} WHERE action_id=$1 ORDER BY ordinal"
            ),
            &[&action],
        )
        .await
        .unwrap();
    rows.iter()
        .zip(0_i32..)
        .map(|(row, position)| {
            assert_eq!(row.get::<_, String>(0), active.activation_id);
            assert_eq!(row.get::<_, String>(1), "clerk");
            assert_eq!(row.get::<_, i32>(2), position);
            (row.get(3), row.get(4), row.get(5))
        })
        .collect()
}

async fn table_exists(fixture: &ClientFixture) -> bool {
    fixture
        .database
        .admin
        .query_one("SELECT pg_catalog.to_regclass($1) IS NOT NULL", &[&TABLE])
        .await
        .unwrap()
        .get(0)
}

async fn active_package(fixture: &ClientFixture) -> (String, String) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT active_package_digest, active_activation_id::text
               FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

/// A register at its second package, which added the optional `remark`.
struct Upgraded {
    fixture: ClientFixture,
    package: VerifiedPackage,
    active: ExpectedRegistryIdentity,
    published: PublishedPackage,
}

impl Upgraded {
    async fn start() -> Self {
        let (fixture, first) = first_package().await;
        Self::over(fixture, &first).await
    }

    async fn over(fixture: ClientFixture, first: &PublishedPackage) -> Self {
        let (package, active, published) =
            proposal_activation::activate_published_over_verified_predecessor(
                &fixture,
                &fixture.registry,
                &fixture.identity,
                &first.predecessor(),
                &with_optional_fields(&source(), &["remark"]),
            )
            .await;
        Self {
            fixture,
            package,
            active,
            published,
        }
    }

    /// The published package that adds the optional `comment` too.
    async fn publish_third(&self) -> (VerifiedPackage, PublishedPackage) {
        let published = proposal_activation::publish_successor(
            &self.fixture,
            self.package.registry(),
            &self.active,
            self.published.predecessor().migration_baseline(),
            &with_optional_fields(&source(), &["remark", "comment"]),
        )
        .await;
        self.fixture
            .database
            .provision_policy_roles(published.0.registry())
            .await;
        published
    }

    async fn assert_list_of_the_second(&self, active: &ExpectedRegistryIdentity) {
        for action in ACTIONS {
            assert_eq!(
                list(&self.fixture, active, action).await,
                [entry(&self.fixture.registry, action, &["remark"])],
                "{action}"
            );
        }
    }

    async fn assert_list_of_the_third(&self, active: &ExpectedRegistryIdentity) {
        for action in ACTIONS {
            assert_eq!(
                list(&self.fixture, active, action).await,
                [
                    entry(self.package.registry(), action, &["comment"]),
                    entry(&self.fixture.registry, action, &["comment", "remark"]),
                ],
                "{action}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_activation_lists_the_revisions_its_actions_continue_from() {
    let upgraded = Upgraded::start().await;
    upgraded.assert_list_of_the_second(&upgraded.active).await;

    let (third, _published) = upgraded.publish_third().await;
    let active = proposal_activation::apply(
        &upgraded.fixture,
        &upgraded.active,
        &upgraded.published,
        &third,
    )
    .await
    .expect("the third package activates");
    upgraded.assert_list_of_the_third(&active).await;
    upgraded.fixture.finish().await;
}

/// Two packages are prepared over the first one. The later apply finds another
/// active package, so it neither activates nor touches the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_activation_over_a_replaced_package_keeps_the_list() {
    let (fixture, first) = first_package().await;
    let (rival, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        first.predecessor().migration_baseline(),
        &with_optional_fields(&source(), &["comment"]),
    )
    .await;
    let upgraded = Upgraded::over(fixture, &first).await;
    let refused = proposal_activation::apply(
        &upgraded.fixture,
        &upgraded.fixture.identity,
        &first,
        &rival,
    )
    .await;
    assert!(refused.is_err(), "the first package is no longer active");
    assert_eq!(
        active_package(&upgraded.fixture).await,
        (
            upgraded.active.package_digest.clone(),
            upgraded.active.activation_id.clone()
        )
    );
    upgraded.assert_list_of_the_second(&upgraded.active).await;
    upgraded.fixture.finish().await;
}

/// A client saves the register revision it read in the metadata. The digest of
/// the archived model is another string, so a list made of it matches nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_list_names_the_revision_the_register_served() {
    let upgraded = Upgraded::start().await;
    let served = upgraded.fixture.registry.revision();
    let archive = upgraded.published.predecessor();
    assert_ne!(
        archive.migration_baseline().registry_revision,
        upgraded.package.registry().revision(),
        "a package states the digest of its model"
    );
    let entries = list(&upgraded.fixture, &upgraded.active, "register-target").await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, served);
    upgraded.fixture.finish().await;
}

/// Without the archive of the active package nothing shows what the step
/// changes, so nothing continues.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_activation_without_the_replaced_package_lists_nothing() {
    let (fixture, _first) = first_package().await;
    let (_, active) = proposal_activation::activate_unverified(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &with_optional_fields(&source(), &["remark"]),
    )
    .await;
    for action in ACTIONS {
        assert!(list(&fixture, &active, action).await.is_empty(), "{action}");
    }
    fixture.finish().await;
}

/// Both activate the active package again, so a call prepared before the
/// second package may still continue after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repair_and_a_role_change_keep_the_list() {
    let upgraded = Upgraded::start().await;
    let fixture = &upgraded.fixture;
    let repaired = proposal_activation::reactivate_for_role_change(
        fixture,
        &upgraded.package,
        &upgraded.active,
    )
    .await;
    assert_ne!(repaired.activation_id, upgraded.active.activation_id);
    upgraded.assert_list_of_the_second(&repaired).await;

    // The register now serves with the migration role alone.
    let role = &fixture.database.migration_role;
    let required =
        registry_breg::postgres::required_policy_roles(upgraded.package.registry(), role);
    registry_breg::postgres::provision_policy_roles(&fixture.database.admin, role, &required)
        .await
        .unwrap();
    let changed = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &fixture.database.migration_config,
        &upgraded.package,
        ActivationDeployment::new("local", "action-continuation", &repaired.database_id),
        ApplyPrecondition::RoleChange { current: &repaired },
        ApplyRoles::new(role, role),
        ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60)).unwrap(),
        fixture.database.activation_audit(),
    ))
    .await
    .expect("the active package activates with one role");
    assert_ne!(changed.activation_id, repaired.activation_id);
    upgraded.assert_list_of_the_second(&changed).await;
    upgraded.fixture.finish().await;
}

/// Completes the activation of `target` over `current` that was interrupted
/// after its schema change.
async fn complete(
    fixture: &ClientFixture,
    current: &ExpectedRegistryIdentity,
    archive: &PublishedPackage,
    target: &VerifiedPackage,
) {
    let predecessor = archive.predecessor();
    let audit = fixture.database.activation_audit();
    let report = reconcile_failed_migration(ReconcileRequest {
        config: &fixture.database.migration_config,
        target_package: target,
        current,
        current_catalog: ReconcileActiveCatalog::VerifiedPredecessor(&predecessor),
        migration_role: &fixture.database.migration_role,
        runtime_role: &fixture.database.runtime_role,
        timeouts: ReconcileTimeouts::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap(),
        audit: ReconcileAudit::Execute(&audit),
        operator_reference: "action-continuation-reconcile",
        events: registry_breg::proposal_events::ActivationEventCapture::new(
            "continuation-reconcile",
        ),
    })
    .await
    .expect("reconciliation completes the pinned target");
    assert_eq!(report.outcome, ReconcileOutcome::Completable);
    assert!(report.executed);
}

/// Applies `target` over the active package of `archive` and stops it after
/// its schema change committed.
async fn interrupt(fixture: &ClientFixture, archive: &PublishedPackage, target: &VerifiedPackage) {
    let archive = archive.predecessor();
    let refused = apply_verified_package(
        ApplyVerifiedPackageRequest::new(
            &fixture.database.migration_config,
            target,
            ActivationDeployment::new(
                "local",
                "action-continuation",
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
        )
        .with_verified_predecessor(&archive)
        .with_fault_for_test(ReviewedMigrationFaultPoint::BeforeActivation),
    )
    .await;
    assert!(refused.is_err(), "the activation is interrupted");
}

/// `bregctl migration reconcile --apply` completes an activation whose schema
/// change committed and whose last transaction did not. The completed
/// activation lists what the apply would have listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_activation_keeps_the_list_once_completed() {
    let upgraded = Upgraded::start().await;
    let fixture = &upgraded.fixture;
    let (third, _published) = upgraded.publish_third().await;

    // A session that permits reads of the list and blocks its writes fails
    // the last transaction.
    let (mut holder, holder_task) = fixture.database.connect_migration().await;
    let held = holder.transaction().await.unwrap();
    held.batch_execute(&format!("LOCK TABLE {TABLE} IN SHARE MODE"))
        .await
        .unwrap();
    let refused =
        proposal_activation::apply(fixture, &upgraded.active, &upgraded.published, &third).await;
    held.rollback().await.unwrap();
    drop(holder);
    holder_task.abort();
    assert!(refused.is_err(), "the blocked list fails the apply");
    upgraded.assert_list_of_the_second(&upgraded.active).await;

    complete(fixture, &upgraded.active, &upgraded.published, &third).await;
    let (package_digest, activation_id) = active_package(fixture).await;
    assert_eq!(package_digest, third.package_digest());
    let active = ExpectedRegistryIdentity {
        package_digest,
        activation_id,
        ..upgraded.active.clone()
    };
    upgraded.assert_list_of_the_third(&active).await;
    upgraded.fixture.finish().await;
}

/// A package an earlier release sealed states a schema without the table. A
/// role change keeps that package active, so it leaves the schema as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_over_a_package_sealed_without_the_table_leaves_it_out() {
    let (fixture, published) = register_of_v062().await;
    let package = published.verified();
    let changed =
        proposal_activation::reactivate_for_role_change(&fixture, &package, &fixture.identity)
            .await;
    assert_ne!(changed.activation_id, fixture.identity.activation_id);
    assert_eq!(
        changed.schema_fingerprint,
        fixture.identity.schema_fingerprint
    );
    assert!(!table_exists(&fixture).await);
    fixture.finish().await;
}

/// The register as v0.62.0 left it, with a package it sealed.
async fn register_of_v062() -> (ClientFixture, PublishedPackage) {
    let (fixture, published) = proposal_activation::start_over_package_of_schema(
        &source(),
        claims(),
        |mutations| mutations,
        None,
        Some(V062),
    )
    .await;
    assert!(!table_exists(&fixture).await);
    (fixture, published)
}

/// The successor of `published` that v0.62.0 sealed, with one more field.
async fn successor_of_v062(
    fixture: &ClientFixture,
    published: &PublishedPackage,
) -> (VerifiedPackage, PublishedPackage) {
    let (_, successor) = proposal_activation::publish_successor_of_schema(
        fixture,
        &fixture.registry,
        &fixture.identity,
        published.predecessor().migration_baseline(),
        &with_optional_fields(&source(), &["remark"]),
        Some(V062),
    )
    .await;
    (successor.verified(), successor)
}

async fn maintenance_status(fixture: &ClientFixture) -> String {
    fixture
        .database
        .admin
        .query_one(
            "SELECT maintenance_status FROM registry_internal.registry_state",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

/// A package that waited while the operator changed the program still
/// activates. The table comes with the first package this release seals, which
/// lists the register it replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successor_sealed_without_the_table_activates_and_leaves_it_out() {
    let (fixture, first) = register_of_v062().await;
    let (second, second_published) = successor_of_v062(&fixture, &first).await;
    let active = proposal_activation::apply(&fixture, &fixture.identity, &first, &second)
        .await
        .expect("the package v0.62.0 sealed activates");
    assert_eq!(active.package_digest, second.package_digest());
    assert_eq!(maintenance_status(&fixture).await, "ready");
    assert!(!table_exists(&fixture).await);

    let (third, _published) = proposal_activation::publish_successor(
        &fixture,
        second.registry(),
        &active,
        second_published.predecessor().migration_baseline(),
        &with_optional_fields(&source(), &["remark", "comment"]),
    )
    .await;
    let active = proposal_activation::apply(&fixture, &active, &second_published, &third)
        .await
        .expect("the package of this release activates");
    for action in ACTIONS {
        assert_eq!(
            list(&fixture, &active, action).await,
            [entry(second.registry(), action, &["comment"])],
            "{action}"
        );
    }
    fixture.finish().await;
}

/// `bregctl migration reconcile --apply` completes such an activation too, and
/// does not add the table either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_successor_sealed_without_the_table_is_completed_without_it() {
    let (fixture, first) = register_of_v062().await;
    let (second, _published) = successor_of_v062(&fixture, &first).await;
    interrupt(&fixture, &first, &second).await;
    assert_ne!(maintenance_status(&fixture).await, "ready");
    assert!(!table_exists(&fixture).await);

    complete(&fixture, &fixture.identity, &first, &second).await;
    assert_eq!(active_package(&fixture).await.0, second.package_digest());
    assert_eq!(maintenance_status(&fixture).await, "ready");
    assert!(!table_exists(&fixture).await);
    fixture.finish().await;
}

/// Once the table is there, no activation leaves a schema without it. `plan`
/// and `apply` refuse the package before maintenance begins, so the active one
/// stays served, with its list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successor_sealed_without_the_table_is_refused_over_a_register_with_it() {
    let upgraded = Upgraded::start().await;
    let fixture = &upgraded.fixture;
    let (_, published) = proposal_activation::publish_successor_of_schema(
        fixture,
        upgraded.package.registry(),
        &upgraded.active,
        upgraded.published.predecessor().migration_baseline(),
        &with_optional_fields(&source(), &["remark", "comment"]),
        Some(V062),
    )
    .await;
    let earlier = published.verified();
    let archive = upgraded.published.predecessor();
    let planned = plan_verified_package(
        ApplyVerifiedPackageRequest::plan(
            &fixture.database.migration_config,
            &earlier,
            ActivationDeployment::new("local", "action-continuation", &upgraded.active.database_id),
            ApplyPrecondition::Successor {
                current: &upgraded.active,
            },
            ApplyRoles::new(
                &fixture.database.migration_role,
                &fixture.database.runtime_role,
            ),
            ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60)).unwrap(),
        )
        .with_verified_predecessor(&archive),
    )
    .await
    .map(|_| ());
    let applied =
        proposal_activation::apply(fixture, &upgraded.active, &upgraded.published, &earlier)
            .await
            .map(|_| ());
    for refused in [planned, applied] {
        let Err(MigrationError::CatalogRefused(reason)) = refused else {
            panic!("the package is refused before maintenance: {refused:?}");
        };
        assert!(reason.contains("Build this package with this release"));
    }
    assert_eq!(maintenance_status(fixture).await, "ready");
    upgraded.assert_list_of_the_second(&upgraded.active).await;
    upgraded.fixture.finish().await;
}

/// Only the table an activation made itself goes away again. Whatever somebody
/// put under its name stays, and the apply is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_object_under_the_name_of_the_table_is_never_dropped() {
    let (fixture, published) = register_of_v062().await;
    let (migration, migration_task) = fixture.database.connect_migration().await;
    migration
        .batch_execute(&format!(
            "CREATE TABLE {TABLE} (kept text) PARTITION BY LIST (kept)"
        ))
        .await
        .unwrap();
    let refused =
        proposal_activation::change_roles(&fixture, &published.verified(), &fixture.identity, 0)
            .await;
    assert!(
        matches!(refused, Err(MigrationError::ActivePackageNotServable(_))),
        "{refused:?}"
    );
    let kind: String = migration
        .query_one(
            "SELECT relkind::text FROM pg_catalog.pg_class
              WHERE oid = pg_catalog.to_regclass($1)",
            &[&TABLE],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(kind, "p");
    drop(migration);
    migration_task.abort();
    fixture.finish().await;
}

/// The first activation over such a package adds the table together with the
/// rest of the target's schema. Interrupted after that, it is completed and
/// not taken back, and then lists the register of the earlier release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_first_activation_with_the_table_is_completed() {
    let (fixture, published) = register_of_v062().await;
    let archive = published.predecessor();
    let (target, _published) = proposal_activation::publish_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        archive.migration_baseline(),
        &with_optional_fields(&source(), &["remark"]),
    )
    .await;
    assert!(!table_exists(&fixture).await, "a rehearsal leaves nothing");
    interrupt(&fixture, &published, &target).await;
    assert!(table_exists(&fixture).await);
    assert_eq!(
        active_package(&fixture).await.0,
        fixture.identity.package_digest
    );

    complete(&fixture, &fixture.identity, &published, &target).await;
    let (package_digest, activation_id) = active_package(&fixture).await;
    assert_eq!(package_digest, target.package_digest());
    let active = ExpectedRegistryIdentity {
        package_digest,
        activation_id,
        ..fixture.identity.clone()
    };
    for action in ACTIONS {
        assert_eq!(
            list(&fixture, &active, action).await,
            [entry(&fixture.registry, action, &["remark"])],
            "{action}"
        );
    }
    fixture.finish().await;
}

/// The package states a schema with the table, so a register whose database
/// lost it is not served. The next activation makes the table again. It knows
/// the package it replaces and no earlier one, so older calls are held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_table_lost_after_its_activation_is_refused_until_the_next_one() {
    let upgraded = Upgraded::start().await;
    let (third, _published) = upgraded.publish_third().await;
    let database = &upgraded.fixture.database;
    let (migration, migration_task) = database.connect_migration().await;
    let catalog = ExpectedManagedCatalog::compiled(upgraded.package.registry());
    let serving = || {
        verify_catalog_identity_for_catalog(
            &migration,
            &upgraded.active,
            &catalog,
            &database.migration_role,
            &database.runtime_role,
        )
    };
    serving().await.expect("the activated register is served");
    database
        .admin
        .batch_execute(&format!("DROP TABLE {TABLE}"))
        .await
        .unwrap();
    assert!(matches!(
        serving().await,
        Err(PostgresKernelError::SchemaFingerprintMismatch { .. })
    ));
    assert_eq!(
        catalog_drift_objects(&migration, upgraded.package.registry(), &catalog)
            .await
            .unwrap(),
        [TABLE],
        "`bregctl doctor` names what is missing"
    );

    let active = proposal_activation::apply(
        &upgraded.fixture,
        &upgraded.active,
        &upgraded.published,
        &third,
    )
    .await
    .expect("the next package activates");
    for action in ACTIONS {
        assert_eq!(
            list(&upgraded.fixture, &active, action).await,
            [entry(upgraded.package.registry(), action, &["comment"])],
            "{action}"
        );
    }
    drop(migration);
    migration_task.abort();
    upgraded.fixture.finish().await;
}

/// Sends `body` as the clerk under `key` and answers the status and the body.
async fn post(
    service: Arc<HttpService>,
    path: &str,
    key: &str,
    body: &Value,
) -> (StatusCode, Value) {
    let (status, _, answer) = clerk_request(
        service,
        "POST",
        path,
        &[("idempotency-key", key)],
        Some(body.clone()),
    )
    .await;
    (status, answer)
}

const REGISTER: &str = "/v1/actions/register-target";
const START: &str = "/v1/actions/correct-name/proposals";

/// How many targets and Proposals the register holds.
async fn written(fixture: &ClientFixture) -> (i64, i64) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM registry_internal.registry_revisions
                      WHERE entity_id='target'),
                    (SELECT count(*) FROM registry_internal.registry_proposal_state)",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

/// The answer to both calls is lost, and two harmless changes follow. Each
/// repeat gets the first answer and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeat_after_harmless_changes_gets_the_first_answer() {
    let (fixture, first) = first_package().await;
    let target = create_target(&fixture.http, "before").await;
    let register = json!({"input": {"name": "One"}});
    let start = json!({"input": {"target": target, "value": "After"}});
    let calls = [(REGISTER, "register", &register), (START, "start", &start)];
    let mut answers = Vec::new();
    for (path, key, body) in calls {
        let answer = post(fixture.service(), path, key, body).await;
        assert!(answer.0.is_success(), "{answer:?}");
        answers.push(answer);
    }
    let written_once = written(&fixture).await;

    let upgraded = Upgraded::over(fixture, &first).await;
    let (third, _published) = upgraded.publish_third().await;
    let fixture = &upgraded.fixture;
    let second = successor_service(fixture, upgraded.package.registry(), &upgraded.active);
    for ((path, key, body), answer) in calls.into_iter().zip(&answers) {
        assert_eq!(&post(second.clone(), path, key, body).await, answer);
    }
    let lookup = json!({"lookupReceipt": register});
    assert_eq!(
        post(second.clone(), REGISTER, "register", &lookup).await,
        answers[0]
    );
    // The key stays spent on what it was used for.
    let other = json!({"input": {"name": "Two"}});
    let (status, refusal) = post(second, REGISTER, "register", &other).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refusal}");

    let active = proposal_activation::apply(fixture, &upgraded.active, &upgraded.published, &third)
        .await
        .expect("the third package activates");
    let service = successor_service(fixture, third.registry(), &active);
    for ((path, key, body), answer) in calls.into_iter().zip(&answers) {
        assert_eq!(&post(service.clone(), path, key, body).await, answer);
    }
    assert_eq!(written(fixture).await, written_once);

    // A receipt past its horizon is gone under an earlier revision too.
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_idempotency
                SET created_at = transaction_timestamp() - interval '2 seconds',
                    receipt_expires_at = transaction_timestamp() - interval '1 second'",
            &[],
        )
        .await
        .unwrap();
    for (path, key, body) in calls {
        let (status, refusal) = post(service.clone(), path, key, body).await;
        assert_eq!(status, StatusCode::GONE, "{refusal}");
    }
    assert_eq!(written(fixture).await, written_once);
    upgraded.fixture.finish().await;
}

/// The second package asks one more optional question. A call from before gets
/// its first answer, and one that was not sent yet still writes its target.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_without_an_added_optional_input_goes_on() {
    let (fixture, first) = first_package().await;
    let register = json!({"input": {"name": "One"}});
    let answer = post(fixture.service(), REGISTER, "register", &register).await;
    assert!(answer.0.is_success(), "{answer:?}");
    let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &first.predecessor(),
        &with_optional_input(&source(), "remark"),
    )
    .await;
    assert_eq!(
        list(&fixture, &active, "register-target").await,
        [entry(&fixture.registry, "register-target", &["remark"])]
    );
    let service = successor_service(&fixture, package.registry(), &active);
    let (before, _) = written(&fixture).await;
    assert_eq!(
        post(service.clone(), REGISTER, "register", &register).await,
        answer
    );
    assert_eq!(written(&fixture).await.0, before);
    // The spent key does not take the answer to the new question.
    let more = json!({"input": {"name": "One", "remark": "Later"}});
    let (status, refusal) = post(service.clone(), REGISTER, "register", &more).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refusal}");
    for (key, body) in [("waiting", &register), ("answered", &more)] {
        let (status, answer) = post(service.clone(), REGISTER, key, body).await;
        assert!(status.is_success(), "{answer}");
    }
    assert_eq!(written(&fixture).await.0, before + 2);
    let remarks = fixture
        .database
        .admin
        .query(
            "SELECT convert_from(snapshot, 'UTF8')::jsonb ->> 'remark'
               FROM registry_internal.registry_revisions WHERE entity_id='target'
              ORDER BY 1 NULLS FIRST",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<_, Option<String>>(0))
        .collect::<Vec<_>>();
    assert_eq!(remarks, [None, None, Some("Later".to_owned())]);
    fixture.finish().await;
}

/// The second package changes what the Action writes, so the repeat is
/// another call and the spent key refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeat_after_a_changed_action_is_refused() {
    let (fixture, first) = first_package().await;
    let register = json!({"input": {"name": "One"}});
    let (status, answer) = post(fixture.service(), REGISTER, "register", &register).await;
    assert!(status.is_success(), "{answer}");
    let written_once = written(&fixture).await;
    let mut changed = with_optional_fields(&source(), &["remark"]);
    changed["actions"]["register-target"]["plan"]["effects"][0]["set"]["note"] =
        json!({"value": "Changed"});
    let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &first.predecessor(),
        &changed,
    )
    .await;
    assert!(list(&fixture, &active, "register-target").await.is_empty());
    let service = successor_service(&fixture, package.registry(), &active);
    let (status, refusal) = post(service, REGISTER, "register", &register).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refusal}");
    assert_eq!(refusal["code"], "idempotency.key-reused");
    assert_eq!(written(&fixture).await, written_once);
    fixture.finish().await;
}
