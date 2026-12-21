// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-test")]

#[path = "support/maintenance_cli.rs"]
mod maintenance_cli;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::ffi::OsStr;

use maintenance_cli::{
    assert_json_fields, ConfiguredBregctl, MaintenanceCliFixture, MaintenanceCommand,
    ORDINARY_PREVIEW_NOTICE,
};
use postgres_harness::TestDatabase;
use registry_breg::external_projection_maintenance::EXTERNAL_PROJECTION_AUDIT_SCHEMA;
use registry_breg::{compile_project, parse_project_yaml, CompileProfile};
use serde_json::{json, Value};
use tokio_postgres::Client;
use uuid::Uuid;

const EXTERNAL_VIEWS_EXAMPLE: &[u8] =
    include_bytes!("../../../products/breg/examples/external-views/registry.yaml");
const EXTERNAL_VIEWS_SOURCE_REVISION: &str = "synthetic-licensing-0.1.0";

const TARGET_PROJECTION: &str = "person-indexed";
const SIBLING_PROJECTION: &str = "holdings-indexed";
const CACHE_TTL_SECONDS: i64 = 300;

const TARGET_BINDING_DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const TARGET_GRANT_DIGEST: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const SIBLING_BINDING_DIGEST: &str =
    "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const SIBLING_GRANT_DIGEST: &str =
    "sha256:4444444444444444444444444444444444444444444444444444444444444444";

const TARGET_SUBJECT_CANARY: &str = "person-subject-canary";
const TARGET_GIVEN_CANARY: &str = "PersonGivenCanary";
const TARGET_FAMILY_CANARY: &str = "PersonFamilyCanary";
const TARGET_SNAPSHOT_CANARY: &str = "person-snapshot-canary";
const UNAVAILABLE_SUBJECT_CANARY: &str = "person-unavailable-subject-canary";
const EXPIRED_SUBJECT_CANARY: &str = "person-expired-subject-canary";
const EXPIRED_SNAPSHOT_CANARY: &str = "person-expired-snapshot-canary";
const INVALIDATED_SUBJECT_CANARY: &str = "person-invalidated-subject-canary";
const INVALIDATED_SNAPSHOT_CANARY: &str = "person-invalidated-snapshot-canary";

const SIBLING_SUBJECT_CANARY: &str = "business-subject-canary";
const SIBLING_SOURCE_CANARY: &str = "holding-source-canary";
const SIBLING_HOLDER_CANARY: &str = "holding-holder-canary";
const SIBLING_PERSON_CANARY: &str = "holding-person-canary";
const SIBLING_SNAPSHOT_CANARY: &str = "holding-snapshot-canary";

const FORBIDDEN_CANARIES: &[&str] = &[
    TARGET_SUBJECT_CANARY,
    TARGET_GIVEN_CANARY,
    TARGET_FAMILY_CANARY,
    TARGET_SNAPSHOT_CANARY,
    UNAVAILABLE_SUBJECT_CANARY,
    EXPIRED_SUBJECT_CANARY,
    EXPIRED_SNAPSHOT_CANARY,
    INVALIDATED_SUBJECT_CANARY,
    INVALIDATED_SNAPSHOT_CANARY,
    SIBLING_SUBJECT_CANARY,
    SIBLING_SOURCE_CANARY,
    SIBLING_HOLDER_CANARY,
    SIBLING_PERSON_CANARY,
    SIBLING_SNAPSHOT_CANARY,
];

struct BoundScope<'a> {
    projection: &'a str,
    epoch: Uuid,
    binding_digest: &'a str,
    grant_digest: &'a str,
    cache_ttl_seconds: i64,
}

#[derive(Debug, Eq, PartialEq)]
struct ScopeRow {
    epoch: Uuid,
    binding_digest: String,
    grant_digest: String,
    cache_ttl_seconds: i64,
    active: bool,
    next_sequence: i64,
    generation: i64,
}

#[derive(Debug, Eq, PartialEq)]
struct ProjectionDbState {
    scope: Option<ScopeRow>,
    refreshes: i64,
    snapshots: i64,
    values: i64,
}

fn zero_refresh_counts() -> Value {
    json!({
        "allocated": 0,
        "published": 0,
        "unavailable": 0,
        "denied": 0,
        "incomplete": 0,
        "invalid-binding": 0,
        "retention-refused": 0,
    })
}

fn zero_snapshot_counts() -> Value {
    json!({
        "fresh": 0,
        "expired": 0,
        "invalidated": 0,
    })
}

async fn db_now(migration: &Client) -> i64 {
    migration
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )
        .await
        .expect("database clock resolves")
        .get(0)
}

async fn insert_scope(migration: &Client, scope: &BoundScope<'_>) {
    migration
        .execute(
            "INSERT INTO registry_internal.registry_external_projection_scopes \
             (projection_id, epoch, binding_digest, grant_digest, cache_ttl_seconds) \
             VALUES ($1, $2, $3, $4, $5)",
            &[
                &scope.projection,
                &scope.epoch,
                &scope.binding_digest,
                &scope.grant_digest,
                &scope.cache_ttl_seconds,
            ],
        )
        .await
        .expect("projection scope inserts");
}

async fn allocate_refresh(migration: &Client, scope: &BoundScope<'_>, subject_key: &str) -> i64 {
    let lease_seconds: i64 = 120;
    migration
        .query_one(
            "SELECT registry_internal.allocate_external_projection_refresh($1, $2, $3, $4, $5, $6)",
            &[
                &scope.projection,
                &scope.epoch,
                &scope.binding_digest,
                &scope.grant_digest,
                &subject_key,
                &lease_seconds,
            ],
        )
        .await
        .expect("refresh allocates")
        .get::<_, Option<i64>>(0)
        .expect("allocated refresh sequence is present")
}

async fn publish_fresh_snapshot(
    migration: &Client,
    scope: &BoundScope<'_>,
    subject_key: &str,
    snapshot_id: &str,
    kind: &str,
    rows: &Value,
    now: i64,
) -> i64 {
    let sequence = allocate_refresh(migration, scope, subject_key).await;
    let observed_at = now - 5;
    let expires_at = observed_at + scope.cache_ttl_seconds;
    let outcome: String = migration
        .query_one(
            "SELECT registry_internal.publish_external_projection($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            &[
                &scope.projection,
                &scope.epoch,
                &scope.binding_digest,
                &scope.grant_digest,
                &sequence,
                &subject_key,
                &snapshot_id,
                &observed_at,
                &expires_at,
                &kind,
                rows,
            ],
        )
        .await
        .expect("snapshot publishes")
        .get(0);
    assert!(
        outcome == "published",
        "compiled publish_external_projection must publish fresh snapshot"
    );
    sequence
}

async fn record_failed_refresh(
    migration: &Client,
    scope: &BoundScope<'_>,
    subject_key: &str,
    reason: &str,
) {
    let sequence = allocate_refresh(migration, scope, subject_key).await;
    let recorded: bool = migration
        .query_one(
            "SELECT registry_internal.fail_external_projection_refresh($1, $2, $3, $4, $5)",
            &[
                &scope.projection,
                &scope.epoch,
                &sequence,
                &subject_key,
                &reason,
            ],
        )
        .await
        .expect("failed refresh records")
        .get(0);
    assert!(
        recorded,
        "compiled fail_external_projection_refresh must record outcome"
    );
}

#[allow(clippy::too_many_arguments)]
async fn insert_absent_snapshot(
    migration: &Client,
    projection: &str,
    epoch: Uuid,
    subject_key: &str,
    snapshot_id: &str,
    observed_at: i64,
    expires_at: i64,
    refresh_sequence: i64,
) {
    migration
        .execute(
            "INSERT INTO registry_internal.registry_external_projection_snapshots \
             (projection_id, epoch, subject_key, snapshot_id, observed_at, expires_at, refresh_sequence, kind) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'absent')",
            &[
                &projection,
                &epoch,
                &subject_key,
                &snapshot_id,
                &observed_at,
                &expires_at,
                &refresh_sequence,
            ],
        )
        .await
        .expect("auxiliary snapshot row inserts");
}

async fn projection_db_state(migration: &Client, projection: &str) -> ProjectionDbState {
    let scope = migration
        .query_opt(
            "SELECT epoch, binding_digest, grant_digest, cache_ttl_seconds, active, next_sequence, generation \
             FROM registry_internal.registry_external_projection_scopes \
             WHERE projection_id = $1",
            &[&projection],
        )
        .await
        .expect("projection scope state reads")
        .map(|row| ScopeRow {
            epoch: row.get(0),
            binding_digest: row.get(1),
            grant_digest: row.get(2),
            cache_ttl_seconds: row.get(3),
            active: row.get(4),
            next_sequence: row.get(5),
            generation: row.get(6),
        });
    let counts = migration
        .query_one(
            "SELECT \
             (SELECT count(*) FROM registry_internal.registry_external_projection_refreshes WHERE projection_id = $1), \
             (SELECT count(*) FROM registry_internal.registry_external_projection_snapshots WHERE projection_id = $1), \
             (SELECT count(*) FROM registry_internal.registry_external_projection_values WHERE projection_id = $1)",
            &[&projection],
        )
        .await
        .expect("projection table counts read");
    ProjectionDbState {
        scope,
        refreshes: counts.get(0),
        snapshots: counts.get(1),
        values: counts.get(2),
    }
}

async fn assert_db_states_unchanged(
    migration: &Client,
    expected_target: &ProjectionDbState,
    expected_sibling: &ProjectionDbState,
    label: &str,
) {
    assert!(
        projection_db_state(migration, TARGET_PROJECTION).await == *expected_target,
        "{label}: target projection state changed"
    );
    assert!(
        projection_db_state(migration, SIBLING_PROJECTION).await == *expected_sibling,
        "{label}: sibling projection state changed"
    );
}

fn assert_purge_audit_pair(
    label: &str,
    request_record: &Value,
    response_record: &Value,
    projection: &str,
    activation_id: &str,
    terminal_outcome: &str,
    expected_epoch: Option<&str>,
) {
    assert_json_fields(
        label,
        request_record,
        &[
            ("kind", json!("externalProjectionMaintenance")),
            ("action", json!("purge")),
            ("projection", json!(projection)),
            ("phase", json!("attempt")),
            ("outcome", json!("started")),
            ("activationId", json!(activation_id)),
            ("actor", json!("breg:external-projection-operator")),
        ],
    );
    assert_json_fields(
        label,
        response_record,
        &[
            ("kind", json!("externalProjectionMaintenance")),
            ("action", json!("purge")),
            ("projection", json!(projection)),
            ("phase", json!("terminal")),
            ("outcome", json!(terminal_outcome)),
            ("activationId", json!(activation_id)),
            ("actor", json!("breg:external-projection-operator")),
        ],
    );
    assert!(
        request_record["correlation"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
            && response_record["correlation"] == request_record["correlation"],
        "{label}: audit record correlations must match"
    );
    match expected_epoch {
        Some(epoch) => assert_json_fields(label, response_record, &[("epoch", json!(epoch))]),
        None => assert!(
            response_record.get("epoch").is_none(),
            "{label}: failed audit response must omit epoch"
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_projection_purge_previews_then_applies_through_configured_bregctl() {
    let configured = ConfiguredBregctl::from_env();
    let database = TestDatabase::create(4).await;
    let project =
        parse_project_yaml(EXTERNAL_VIEWS_EXAMPLE).expect("external-views example parses");
    let compiled = compile_project(&project, &[], CompileProfile::Production)
        .expect("external-views example compiles for production");
    let cli = MaintenanceCliFixture::new("external-projection-cli", configured, &database);
    let (migration, migration_task) = database.connect_migration().await;
    database.provision_policy_roles(&compiled).await;
    let expected = cli
        .activate_package(
            &migration,
            &compiled,
            EXTERNAL_VIEWS_SOURCE_REVISION,
            EXTERNAL_VIEWS_EXAMPLE,
        )
        .await;

    // Seed the bound target projection with real compiled refresh/publish calls
    // plus minimal expired and invalidated snapshot rows; leave the sibling
    // projection unbound first to exercise unbound preview and apply refusal.
    let target_scope = BoundScope {
        projection: TARGET_PROJECTION,
        epoch: Uuid::new_v4(),
        binding_digest: TARGET_BINDING_DIGEST,
        grant_digest: TARGET_GRANT_DIGEST,
        cache_ttl_seconds: CACHE_TTL_SECONDS,
    };
    let target_epoch = target_scope.epoch.to_string();
    let now = db_now(&migration).await;
    insert_scope(&migration, &target_scope).await;
    let fresh_sequence = publish_fresh_snapshot(
        &migration,
        &target_scope,
        TARGET_SUBJECT_CANARY,
        TARGET_SNAPSHOT_CANARY,
        "one",
        &json!([{
            "source_key": TARGET_SUBJECT_CANARY,
            "fields": {
                "given-name": TARGET_GIVEN_CANARY,
                "family-name": TARGET_FAMILY_CANARY,
            }
        }]),
        now,
    )
    .await;
    record_failed_refresh(
        &migration,
        &target_scope,
        UNAVAILABLE_SUBJECT_CANARY,
        "unavailable",
    )
    .await;
    insert_absent_snapshot(
        &migration,
        TARGET_PROJECTION,
        target_scope.epoch,
        EXPIRED_SUBJECT_CANARY,
        EXPIRED_SNAPSHOT_CANARY,
        now - 70,
        now - 10,
        fresh_sequence,
    )
    .await;
    insert_absent_snapshot(
        &migration,
        TARGET_PROJECTION,
        Uuid::new_v4(),
        INVALIDATED_SUBJECT_CANARY,
        INVALIDATED_SNAPSHOT_CANARY,
        now - 5,
        now + CACHE_TTL_SECONDS - 5,
        fresh_sequence,
    )
    .await;

    let target_before = ProjectionDbState {
        scope: Some(ScopeRow {
            epoch: target_scope.epoch,
            binding_digest: TARGET_BINDING_DIGEST.to_owned(),
            grant_digest: TARGET_GRANT_DIGEST.to_owned(),
            cache_ttl_seconds: CACHE_TTL_SECONDS,
            active: true,
            next_sequence: 2,
            generation: 0,
        }),
        refreshes: 2,
        snapshots: 3,
        values: 1,
    };
    let sibling_unbound = ProjectionDbState {
        scope: None,
        refreshes: 0,
        snapshots: 0,
        values: 0,
    };
    assert_db_states_unchanged(
        &migration,
        &target_before,
        &sibling_unbound,
        "initial seeded state",
    )
    .await;

    let absent_audit_dir = cli.absent_path("absent-audit");
    assert!(!absent_audit_dir.exists());
    let absent_runtime_config = cli.write_runtime_config(
        "absent-runtime.yaml",
        &expected.package_digest,
        &absent_audit_dir,
    );

    // 1. Unbound projection: JSON preview succeeds against an absent audit
    // directory without creating it, and --apply is refused as a domain
    // refusal with a failed audit pair and no database mutation.
    let sibling_args = [OsStr::new("--projection"), OsStr::new(SIBLING_PROJECTION)];
    let unbound_preview_cmd = MaintenanceCommand {
        subcommand: &["external-projection", "purge"],
        runtime_config: &absent_runtime_config,
        extra_args: &sibling_args,
        forbidden: FORBIDDEN_CANARIES,
    };
    let unbound_preview = cli
        .run_json_ok(
            &unbound_preview_cmd,
            false,
            "unbound external-projection purge JSON preview",
        )
        .await;
    assert_json_fields(
        "unbound external-projection purge preview scope",
        &unbound_preview["scope"],
        &[
            ("projection", json!(SIBLING_PROJECTION)),
            ("epoch", Value::Null),
            ("active", json!(false)),
            ("bindingDigest", Value::Null),
            ("grantDigest", Value::Null),
            ("cacheTtlSeconds", Value::Null),
            ("packageDigest", json!(expected.package_digest)),
            ("activationId", json!(expected.activation_id)),
            ("refreshCounts", zero_refresh_counts()),
            ("snapshotCounts", zero_snapshot_counts()),
        ],
    );
    assert!(
        !absent_audit_dir.exists(),
        "unbound JSON preview must not create a missing audit directory"
    );
    assert_db_states_unchanged(
        &migration,
        &target_before,
        &sibling_unbound,
        "unbound external-projection purge preview",
    )
    .await;

    let unbound_audit_dir = cli.absent_path("unbound-audit");
    let unbound_runtime_config = cli.write_runtime_config(
        "unbound-runtime.yaml",
        &expected.package_digest,
        &unbound_audit_dir,
    );
    let unbound_apply_cmd = MaintenanceCommand {
        runtime_config: &unbound_runtime_config,
        ..unbound_preview_cmd
    };
    let unbound_refusal = cli
        .run_json_domain_refusal(
            &unbound_apply_cmd,
            true,
            "external-projection.not-bound",
            "externalProjection",
            "unbound external-projection purge apply",
        )
        .await;
    assert_json_fields(
        "unbound external-projection purge apply diagnostic",
        &unbound_refusal,
        &[
            ("artifact", json!("external-projection-operation")),
            (
                "suggestedAction",
                json!("verify-external-projection-operation"),
            ),
        ],
    );
    assert_db_states_unchanged(
        &migration,
        &target_before,
        &sibling_unbound,
        "unbound external-projection purge apply",
    )
    .await;
    let (unbound_request, unbound_response) = cli.read_audit_pair(
        &unbound_audit_dir,
        "unbound external-projection purge audit",
        EXTERNAL_PROJECTION_AUDIT_SCHEMA,
        FORBIDDEN_CANARIES,
    );
    assert_purge_audit_pair(
        "unbound external-projection purge audit",
        &unbound_request,
        &unbound_response,
        SIBLING_PROJECTION,
        &expected.activation_id,
        "failed",
        None,
    );

    // Bind the sibling projection with its own cached snapshot so the bound
    // purge proof also verifies that sibling scopes and rows stay untouched.
    let sibling_scope = BoundScope {
        projection: SIBLING_PROJECTION,
        epoch: Uuid::new_v4(),
        binding_digest: SIBLING_BINDING_DIGEST,
        grant_digest: SIBLING_GRANT_DIGEST,
        cache_ttl_seconds: CACHE_TTL_SECONDS,
    };
    insert_scope(&migration, &sibling_scope).await;
    publish_fresh_snapshot(
        &migration,
        &sibling_scope,
        SIBLING_SUBJECT_CANARY,
        SIBLING_SNAPSHOT_CANARY,
        "complete-collection",
        &json!([{
            "source_key": SIBLING_SOURCE_CANARY,
            "fields": {
                "share-class": "ordinary",
                "share-count": 10,
                "shareholder-type": "person",
                "shareholder-key": SIBLING_HOLDER_CANARY,
                "person-key": SIBLING_PERSON_CANARY,
            }
        }]),
        now,
    )
    .await;
    let sibling_bound = ProjectionDbState {
        scope: Some(ScopeRow {
            epoch: sibling_scope.epoch,
            binding_digest: SIBLING_BINDING_DIGEST.to_owned(),
            grant_digest: SIBLING_GRANT_DIGEST.to_owned(),
            cache_ttl_seconds: CACHE_TTL_SECONDS,
            active: true,
            next_sequence: 1,
            generation: 0,
        }),
        refreshes: 1,
        snapshots: 1,
        values: 1,
    };
    assert_db_states_unchanged(
        &migration,
        &target_before,
        &sibling_bound,
        "sibling bound state",
    )
    .await;

    // 2. Bound JSON preview against the still-absent audit directory: exits 0,
    // applied: false, empty stderr, reports real refresh/snapshot counts,
    // creates no audit directory, and mutates no database rows.
    let target_args = [OsStr::new("--projection"), OsStr::new(TARGET_PROJECTION)];
    let absent_cmd = MaintenanceCommand {
        subcommand: &["external-projection", "purge"],
        runtime_config: &absent_runtime_config,
        extra_args: &target_args,
        forbidden: FORBIDDEN_CANARIES,
    };
    let preview_report = cli
        .run_json_ok(
            &absent_cmd,
            false,
            "bound external-projection purge JSON preview",
        )
        .await;
    let expected_refresh_counts = json!({
        "allocated": 0,
        "published": 1,
        "unavailable": 1,
        "denied": 0,
        "incomplete": 0,
        "invalid-binding": 0,
        "retention-refused": 0,
    });
    let expected_snapshot_counts = json!({
        "fresh": 1,
        "expired": 1,
        "invalidated": 1,
    });
    assert_json_fields(
        "bound external-projection purge JSON preview scope",
        &preview_report["scope"],
        &[
            ("projection", json!(TARGET_PROJECTION)),
            ("epoch", json!(target_epoch)),
            ("active", json!(true)),
            ("bindingDigest", json!(TARGET_BINDING_DIGEST)),
            ("grantDigest", json!(TARGET_GRANT_DIGEST)),
            ("cacheTtlSeconds", json!(CACHE_TTL_SECONDS)),
            ("packageDigest", json!(expected.package_digest)),
            ("activationId", json!(expected.activation_id)),
            ("refreshCounts", expected_refresh_counts),
            ("snapshotCounts", expected_snapshot_counts),
        ],
    );
    assert!(
        !absent_audit_dir.exists(),
        "bound JSON preview must not create a missing audit directory"
    );
    assert_db_states_unchanged(
        &migration,
        &target_before,
        &sibling_bound,
        "bound external-projection purge JSON preview",
    )
    .await;

    // 3. Occupied and locked companion: human text preview succeeds with the
    // exact ordinary preview notice and leaves companion and database unchanged.
    let (occupied_runtime_config, mut companion) = cli
        .prepare_occupied_companion(
            "occupied-audit",
            "occupied-runtime.yaml",
            &expected.package_digest,
            "breg-test-prior-audit/v1",
            "prior-companion-entry",
        )
        .await;
    let occupied_cmd = MaintenanceCommand {
        runtime_config: &occupied_runtime_config,
        ..absent_cmd
    };
    let text_stdout = cli
        .run_text_preview(
            &occupied_cmd,
            ORDINARY_PREVIEW_NOTICE,
            "bound external-projection purge text preview",
        )
        .await;
    assert!(
        text_stdout.starts_with("External projection purge preview.\n")
            && text_stdout.contains(TARGET_PROJECTION)
            && text_stdout.contains(&target_epoch)
            && !text_stdout.contains("Purged")
            && !text_stdout.contains("Erased"),
        "text external-projection purge preview stdout must report a preview without purge claims"
    );
    for (field, want) in [
        ("active", "true"),
        ("cache TTL seconds", "300"),
        ("fresh snapshots", "1"),
        ("expired snapshots", "1"),
        ("invalidated snapshots", "1"),
    ] {
        assert!(
            text_stdout
                .lines()
                .any(|line| line.contains(field) && line.trim_end().ends_with(want)),
            "text external-projection purge preview stdout must report expected `{field}`"
        );
    }
    companion.assert_unchanged("bound external-projection purge text preview");
    assert_db_states_unchanged(
        &migration,
        &target_before,
        &sibling_bound,
        "bound external-projection purge text preview",
    )
    .await;

    // 4. --apply fails operationally (exit 3) while the companion audit lock is
    // held, leaving companion bytes and database state unchanged.
    let locked_failure = cli
        .run_json_operational_failure(
            &occupied_cmd,
            true,
            "external-projection.audit.unavailable",
            "audit",
            "locked external-projection purge apply",
        )
        .await;
    assert_json_fields(
        "locked external-projection purge apply diagnostic",
        &locked_failure,
        &[
            ("artifact", json!("runtime-configuration")),
            ("suggestedAction", json!("correct-runtime-configuration")),
        ],
    );
    companion.assert_unchanged("locked external-projection purge apply");
    assert_db_states_unchanged(
        &migration,
        &target_before,
        &sibling_bound,
        "locked external-projection purge apply",
    )
    .await;

    // 5. After releasing the companion lock, --apply succeeds, deactivates only
    // the target scope, increments its generation, deletes its cached rows,
    // preserves the sibling projection, and appends a correlated audit pair.
    companion.unlock();
    let apply_report = cli
        .run_json_ok(&occupied_cmd, true, "bound external-projection purge apply")
        .await;
    let apply_scope = &apply_report["scope"];
    assert_json_fields(
        "bound external-projection purge apply scope",
        apply_scope,
        &[
            ("projection", json!(TARGET_PROJECTION)),
            ("epoch", json!(target_epoch)),
            ("active", json!(false)),
            ("bindingDigest", json!(TARGET_BINDING_DIGEST)),
            ("grantDigest", json!(TARGET_GRANT_DIGEST)),
            ("cacheTtlSeconds", json!(CACHE_TTL_SECONDS)),
            ("packageDigest", json!(expected.package_digest)),
            ("activationId", json!(expected.activation_id)),
        ],
    );
    assert!(
        apply_scope.get("refreshCounts").is_none() && apply_scope.get("snapshotCounts").is_none(),
        "external-projection purge apply scope must omit inspect-only count maps"
    );

    let target_after = ProjectionDbState {
        scope: Some(ScopeRow {
            epoch: target_scope.epoch,
            binding_digest: TARGET_BINDING_DIGEST.to_owned(),
            grant_digest: TARGET_GRANT_DIGEST.to_owned(),
            cache_ttl_seconds: CACHE_TTL_SECONDS,
            active: false,
            next_sequence: 2,
            generation: 1,
        }),
        refreshes: 0,
        snapshots: 0,
        values: 0,
    };
    assert_db_states_unchanged(
        &migration,
        &target_after,
        &sibling_bound,
        "bound external-projection purge apply",
    )
    .await;

    let post_purge_preview = cli
        .run_json_ok(
            &absent_cmd,
            false,
            "post-purge external-projection purge JSON preview",
        )
        .await;
    assert_json_fields(
        "post-purge external-projection purge preview scope",
        &post_purge_preview["scope"],
        &[
            ("projection", json!(TARGET_PROJECTION)),
            ("epoch", json!(target_epoch)),
            ("active", json!(false)),
            ("bindingDigest", json!(TARGET_BINDING_DIGEST)),
            ("grantDigest", json!(TARGET_GRANT_DIGEST)),
            ("cacheTtlSeconds", json!(CACHE_TTL_SECONDS)),
            ("packageDigest", json!(expected.package_digest)),
            ("activationId", json!(expected.activation_id)),
            ("refreshCounts", zero_refresh_counts()),
            ("snapshotCounts", zero_snapshot_counts()),
        ],
    );
    assert!(
        !absent_audit_dir.exists(),
        "post-purge JSON preview must not create a missing audit directory"
    );

    let (request_record, response_record) = companion.read_appended_pair(
        &cli,
        "bound external-projection purge companion audit",
        EXTERNAL_PROJECTION_AUDIT_SCHEMA,
        FORBIDDEN_CANARIES,
    );
    assert_purge_audit_pair(
        "bound external-projection purge companion audit",
        &request_record,
        &response_record,
        TARGET_PROJECTION,
        &expected.activation_id,
        "purged",
        Some(&target_epoch),
    );

    drop(migration);
    migration_task.abort();
    database.cleanup().await;
}
