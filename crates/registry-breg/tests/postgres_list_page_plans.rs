// SPDX-License-Identifier: Apache-2.0

//! List page plans on real PostgreSQL: a filtered page reaches the declared
//! index that leads with its filter and continues with its order, on the
//! first page and on a continuation deep into the filtered set. A caller held
//! to a row boundary reaches the index the compiler emits for that boundary,
//! on its pages, its count and its lookups, even on a table whose Proposal
//! policies the planner cannot see through. The assertions are on plan shape,
//! never on timing: the index the page seeks, how many rows each plan node
//! reads, and whether a sort is needed to merge bounded ranges.

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedClaimValue,
    VerifiedRequestClaims,
};
use registry_breg::compiler::{compile_project, module_digest, CompileProfile};
use registry_breg::contract::{parse_module_yaml, parse_project_yaml};
use registry_breg::cursor::CursorCodec;
use registry_breg::migration::{
    apply_verified_package, ActivationDeployment, ApplyPrecondition, ApplyRoles, ApplyTimeouts,
    ApplyVerifiedPackageRequest,
};
use registry_breg::package::{
    load_package, prepare_package, PackageBuildRequest, PackageLoadContext,
    PackageMigrationPlanInput, PackageModuleSource, PackageSourceFile,
};
use registry_breg::postgres::{
    install_compiled_schema, managed_schema_fingerprint, policy_role_name, ConnectionConfig,
    ExpectedManagedCatalog, ExpectedRegistryIdentity, PolicyLayout, PolicyRoleKind, PoolBounds,
    PostgresRecordReadService, RegistryLockKey,
};
use registry_breg::CompiledRegistry;
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use tower::Service as _;
use zeroize::Zeroizing;

const INSTANCE: &str = "list-page-plan-instance";
const DATABASE: &str = "list-page-plan-database";
const SOURCE_REVISION: &str = "list-page-plan-source-revision";
const FIXTURE_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: asset-list
    steps:
      - id: list-assets
        entity: asset
        accessProfile: reader
        claims: {principal: package-reader}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;

const SITE_JOURNEYS: &[u8] = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: site-list
    steps:
      - id: list-sites
        entity: site
        accessProfile: regional-reader
        claims: {principal: package-reader, region: region-000}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;

/// Sites seeded in total, spread evenly over the regions, so one region holds
/// three pages of sites and a fraction of a percent of the table.
const SITES: usize = 45_000;
const REGIONS: usize = 150;
const SITES_PER_REGION: usize = SITES / REGIONS;
/// The region the bounded reader's claim names.
const CALLER_REGION: usize = 7;
/// The compiler-owned index for the bounded reader's `region` boundary.
const ROW_BOUNDARY_INDEX: &str = "row-boundary:region";

/// Rows seeded in total. Each of the three kinds holds a third of them, and
/// each status holds a third of a kind.
const ASSETS: usize = 45_000;
const PAGE: usize = 100;
/// Pages walked before the continuation whose plan is measured. Sixty pages
/// reach past the first status of a kind, so the measured page continues
/// inside a later run of equal sort values.
const DEEP_PAGES: usize = 60;
/// The most rows one plan node may read or discard to serve one page. A page
/// that seeks its index reads the page and the row that proves a next page;
/// a page that sorts or walks a prefix reads thousands.
const ROWS_PER_PAGE_BOUND: f64 = 4.0 * PAGE as f64;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filtered_page_sorted_by_a_near_unique_field_seeks_its_declared_index() {
    let fixture = Fixture::activate(&ASSET_SOURCES).await;
    fixture
        .assert_first_and_deep_pages_seek(Some("code"), "by-kind-code")
        .await;
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filtered_page_sorted_by_a_low_cardinality_field_seeks_its_declared_index() {
    let fixture = Fixture::activate(&ASSET_SOURCES).await;
    fixture
        .assert_first_and_deep_pages_seek(Some("status"), "by-kind-status")
        .await;
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nullable_order_seeks_and_walks_ties_and_nulls_for_both_readers() {
    let fixture = Fixture::activate(&ASSET_SOURCES).await;
    let asset = &fixture.registry.entities()["asset"];
    let index = &fixture.registry.physical_names().entities["asset"].indexes["by-kind-priority"];
    let expected = fixture
        .database
        .admin
        .query(
            &format!(
                r#"SELECT record_id::text, "{}" FROM registry_data."{}"
                   WHERE "{}" = 'kind-1' ORDER BY "{}" ASC NULLS LAST, record_id"#,
                asset.fields["code"].physical_name,
                asset.physical_table,
                asset.fields["kind"].physical_name,
                asset.fields["priority"].physical_name
            ),
            &[],
        )
        .await
        .expect("reference order");
    assert_eq!(expected.len(), ASSETS / 3);
    assert_eq!(expected.len() % PAGE, 0, "exact last page");
    for reader in ["reader", "regional-reader"] {
        let endpoint = format!("/v1/records/assets?accessProfile={reader}");
        let first = format!(
            "{endpoint}&$filter=kind%20eq%20'kind-1'&$orderby=priority&$select=code&limit={PAGE}"
        );
        let mut url = first.clone();
        for (page, rows) in expected.chunks_exact(PAGE).enumerate() {
            let (status, body) = send(&fixture.app, &url).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let nodes = fixture.take_plan();
            if page == DEEP_PAGES {
                assert_rows_per_node(&nodes, "the deep nullable continuation");
                assert_eq!(
                    nodes
                        .iter()
                        .filter(|node| node["indexName"].as_str() == Some(index)
                            && matches!(
                                node["nodeType"].as_str(),
                                Some("Index Scan" | "Index Only Scan")
                            ))
                        .count(),
                    2,
                    "the non-null tail and the nulls both seek {index}: {nodes:?}"
                );
            }
            let items = body["items"].as_array().expect("items");
            assert_eq!(items.len(), PAGE);
            for (item, row) in items.iter().zip(rows) {
                assert_eq!(item["recordId"], row.get::<_, String>(0));
                assert_eq!(item["domainData"], json!({"code": row.get::<_, String>(1)}));
            }
            let next = &body["pageInfo"]["nextCursor"];
            if (page + 1) * PAGE == expected.len() {
                assert!(next.is_null(), "exact last page");
            } else {
                url = format!("{endpoint}&cursor={}", next.as_str().expect("continues"));
            }
        }

        let mut url = format!("{first}&$count=true");
        for _ in 0..2 {
            let (status, body) = send(&fixture.app, &url).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["count"], json!(expected.len()));
            let cursor = body["pageInfo"]["nextCursor"].as_str().expect("continues");
            url = format!("{endpoint}&cursor={cursor}");
        }
        if reader == "reader" {
            let (status, error) = send(
                &fixture.app,
                &url.replacen("=reader", "=regional-reader", 1),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
            assert_eq!(error["code"], "query.cursor-invalid");
        }
        let (status, other) = send(&fixture.app, &first.replace("kind-1", "kind-2")).await;
        assert_eq!(status, StatusCode::OK, "{other}");
        assert_eq!(
            other["items"].as_array().expect("items").is_empty(),
            reader == "regional-reader"
        );
        fixture.take_plan();
    }
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filtered_page_in_id_order_seeks_its_declared_index() {
    let fixture = Fixture::activate(&ASSET_SOURCES).await;
    fixture
        .assert_first_and_deep_pages_seek(None, "by-kind")
        .await;
    fixture.cleanup().await;
}

/// The bounded reader's pages and count read only the rows of the caller's
/// region, through the index the compiler emits for its row boundary, and a
/// lookup seeks an index. Row-level security still decides: the walk returns
/// exactly the rows of the caller's region, and a lookup of a record outside
/// it finds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bounded_page_count_and_lookup_read_only_the_callers_rows() {
    let fixture = Fixture::activate(&SITE_SOURCES).await;
    fixture.assert_bounded_reads_seek().await;
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_login_sees_zero_rows_and_profile_role_sees_only_its_policies() {
    let fixture = Fixture::activate(&SITE_SOURCES).await;
    let site = &fixture.registry.entities()["site"];
    let table = &site.physical_table;
    let record_role = policy_role_name(
        &fixture.database.runtime_role,
        PolicyRoleKind::Record,
        "regional-reader",
    );
    let proposal_role = policy_role_name(
        &fixture.database.runtime_role,
        PolicyRoleKind::Proposal,
        "regional-reader",
    );

    let mut client = fixture
        .pool
        .get_for_test()
        .await
        .expect("runtime connection");
    let tx = client.transaction().await.expect("runtime transaction");
    tx.batch_execute(&format!(
        "SELECT set_config('registry.active_package_revision', '{}', true),
                set_config('registry.access_profile', 'regional-reader', true),
                set_config('registry.row_boundaries', '[{{\"field\":\"region\",\"operator\":\"equals\",\"values\":[\"region-007\"]}}]', true),
                set_config('registry.principal', 'test-principal', true);",
        fixture.active.activation_id
    ))
    .await
    .expect("install runtime claims");
    let runtime_rows: i64 = tx
        .query_one(
            &format!("SELECT count(*) FROM registry_data.\"{table}\""),
            &[],
        )
        .await
        .expect("runtime count")
        .get(0);
    assert_eq!(
        runtime_rows, 0,
        "runtime login without SET LOCAL ROLE must see zero rows"
    );

    tx.batch_execute(&format!("SET LOCAL ROLE \"{}\"", proposal_role.as_str()))
        .await
        .expect("switch to proposal role");
    let proposal_rows: i64 = tx
        .query_one(
            &format!("SELECT count(*) FROM registry_data.\"{table}\""),
            &[],
        )
        .await
        .expect("proposal role count")
        .get(0);
    assert_eq!(
        proposal_rows, 0,
        "proposal role without proposal context must not inherit record read policies"
    );

    tx.batch_execute(&format!("SET LOCAL ROLE \"{}\"", record_role.as_str()))
        .await
        .expect("switch to record role");
    let record_rows: i64 = tx
        .query_one(
            &format!("SELECT count(*) FROM registry_data.\"{table}\""),
            &[],
        )
        .await
        .expect("record role count")
        .get(0);
    assert_eq!(
        record_rows, SITES_PER_REGION as i64,
        "record role sees exactly the caller's region"
    );

    // Savepoint rollback restores the outer transaction role.
    tx.batch_execute("SAVEPOINT sp_role;")
        .await
        .expect("savepoint");
    tx.batch_execute("SET LOCAL ROLE NONE;")
        .await
        .expect("reset in savepoint");
    let none_rows: i64 = tx
        .query_one(
            &format!("SELECT count(*) FROM registry_data.\"{table}\""),
            &[],
        )
        .await
        .expect("none count")
        .get(0);
    assert_eq!(none_rows, 0);
    tx.batch_execute("ROLLBACK TO SAVEPOINT sp_role;")
        .await
        .expect("rollback savepoint");
    let restored_user: String = tx
        .query_one("SELECT current_user::text", &[])
        .await
        .expect("current_user")
        .get(0);
    assert_eq!(restored_user, record_role.as_str());

    // Malformed row boundary yields zero rows instead of leaking rows.
    tx.batch_execute("SELECT set_config('registry.row_boundaries', '{\"bad\":true}', true);")
        .await
        .expect("malformed boundary");
    let malformed_rows: i64 = tx
        .query_one(
            &format!("SELECT count(*) FROM registry_data.\"{table}\""),
            &[],
        )
        .await
        .expect("malformed boundary count")
        .get(0);
    assert_eq!(malformed_rows, 0);

    // Derived profile role must not execute internal write functions.
    let err = tx
        .execute(
            "INSERT INTO registry_internal.registry_state (singleton) VALUES (false)",
            &[],
        )
        .await
        .expect_err("profile role denied internal write");
    assert_eq!(
        err.code().map(|c| c.code()),
        Some("42501"),
        "expected insufficient_privilege (42501), got {err:?}"
    );
    tx.rollback().await.expect("rollback");
    drop(client);
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pool_recycle_rejects_connection_with_mismatched_current_user() {
    let fixture = Fixture::activate(&SITE_SOURCES).await;
    let record_role = policy_role_name(
        &fixture.database.runtime_role,
        PolicyRoleKind::Record,
        "regional-reader",
    );
    let one_conn_pool = ConnectionConfig::from_test_config(
        fixture.database.runtime_raw_config(),
        PoolBounds::new(
            1,
            Duration::from_secs(30),
            Duration::from_secs(30),
            Duration::from_secs(30),
        )
        .expect("1-conn bounds"),
    )
    .expect("1-conn config")
    .build_pool()
    .expect("single-connection pool");

    // Simulate a leaked session-level SET ROLE on the sole pooled connection.
    {
        let client = one_conn_pool.get_for_test().await.expect("acquire first");
        client
            .batch_execute(&format!("SET ROLE \"{}\"", record_role.as_str()))
            .await
            .expect("simulate session role leak");
        let leaked: String = client
            .query_one("SELECT current_user::text", &[])
            .await
            .expect("current_user")
            .get(0);
        assert_eq!(leaked, record_role.as_str());
    }

    // post_recycle must discard the poisoned connection and return one at session_user.
    let fresh = one_conn_pool
        .get_for_test()
        .await
        .expect("acquire after leak");
    let row = fresh
        .query_one("SELECT current_user::text, session_user::text", &[])
        .await
        .expect("query users");
    let current: String = row.get(0);
    let session: String = row.get(1);
    assert_eq!(
        current, session,
        "post_recycle must never return a connection with mismatched current_user"
    );
    drop(fresh);
    drop(one_conn_pool);
    fixture.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_policy_layout_is_refused_at_startup_and_transaction_open() {
    assert!(PolicyLayout::parse("unknown-layout").is_err());
    let fixture = Fixture::activate(&SITE_SOURCES).await;
    // Drop CHECK constraint temporarily so we can persist an unknown layout value.
    fixture
        .database
        .admin
        .batch_execute(
            "ALTER TABLE registry_internal.registry_state
               DROP CONSTRAINT IF EXISTS registry_state_policy_layout_closed;
             UPDATE registry_internal.registry_state
               SET policy_layout = 'future-layout'
               WHERE singleton;",
        )
        .await
        .expect("set unknown policy_layout");

    // Transaction open via the read path refuses the unknown policy_layout.
    let (status, body) = send(
        &fixture.app,
        "/v1/records/sites?accessProfile=regional-reader&limit=10",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "transaction open must refuse unknown policy_layout: {body}"
    );

    // Direct runtime transaction open refuses as well.
    let mut client = fixture.pool.get_for_test().await.expect("runtime client");
    let tx_err = registry_breg::postgres::begin_record_transaction(
        &mut client,
        fixture.lock_key,
        Duration::from_secs(2),
        &fixture.active,
        &registry_breg::postgres::ClaimContext::for_compiled(
            &fixture.registry,
            "site",
            Some("test-principal".to_owned()),
            "regional-reader",
            None,
            vec![registry_breg::postgres::RowBoundaryContext::Equals {
                field: "region".to_owned(),
                value: region(CALLER_REGION),
            }],
        )
        .expect("claims"),
    )
    .await
    .err()
    .expect("begin_record_transaction must refuse unknown policy_layout");
    let _ = tx_err;
    drop(client);
    fixture.cleanup().await;
}

/// What one fixture compiles and seeds: the module and project sources, and
/// the synthetic rows its table holds.
struct Sources {
    module: &'static [u8],
    project: fn(&str) -> Vec<u8>,
    seed: Seed,
}

#[derive(Clone, Copy)]
enum Seed {
    Assets,
    Sites,
}

const ASSET_SOURCES: Sources = Sources {
    module: MODULE,
    project: project_bytes,
    seed: Seed::Assets,
};

const SITE_SOURCES: Sources = Sources {
    module: SITE_MODULE,
    project: site_project_bytes,
    seed: Seed::Sites,
};

struct Fixture {
    database: TestDatabase,
    registry: Arc<CompiledRegistry>,
    active: ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    app: axum::Router,
    plans: Arc<Mutex<Vec<Value>>>,
    pool: registry_breg::postgres::RuntimePool,
}

impl Fixture {
    async fn activate(sources: &Sources) -> Self {
        let database = TestDatabase::create(2).await;
        let registry = Arc::new(compile_registry(sources));
        database.provision_policy_roles(&registry).await;
        let fingerprint = rehearsed_fingerprint(&database, &registry).await;
        let prepared =
            prepare_package(build_request(sources, &fingerprint)).expect("package prepares");
        let root = tempfile::Builder::new()
            .prefix("registry-list-page-plan-package-")
            .tempdir_in(
                std::env::temp_dir()
                    .canonicalize()
                    .expect("canonical temporary root"),
            )
            .expect("package temporary directory creates");
        let package: PathBuf = root.path().join("package");
        prepared
            .publish_to_directory(&package)
            .expect("package publishes");
        let verified = load_package(
            &package,
            &PackageLoadContext {
                posture: registry_platform_config::Posture::Development,
            },
        )
        .expect("published package loads");
        let active = apply_verified_package(ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            &verified,
            ActivationDeployment::new("local", INSTANCE, DATABASE),
            ApplyPrecondition::InitialActivation,
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(1), Duration::from_secs(60))
                .expect("test timeouts are bounded"),
            database.activation_audit(),
        ))
        .await
        .expect("package activates");
        match sources.seed {
            Seed::Assets => seed_assets(&database, &registry, &active).await,
            Seed::Sites => seed_sites(&database, &registry, &active).await,
        }

        let pool = database.runtime_config.build_pool().expect("bounded pool");
        let cursors = Arc::new(
            CursorCodec::new(Zeroizing::new(vec![0x41; 32]), Duration::from_secs(300))
                .expect("test cursor key"),
        );
        let plans = Arc::new(Mutex::new(Vec::new()));
        let lock_key = RegistryLockKey::derive(&active.package_id)
            .expect("bounded lock key")
            .for_posture(verified.posture());
        let service = PostgresRecordReadService::new(
            pool.clone(),
            registry.clone(),
            active.clone(),
            lock_key,
            Duration::from_secs(2),
            registry_breg::audit::test_support::capturing(
                AuditProfile::production_from_secret_bytes(vec![0x42; 32].into())
                    .expect("keyed audit"),
            )
            .0,
            cursors.clone(),
        )
        .with_query_plan_for_test(plans.clone());
        let app = router(Arc::new(HttpService::new(
            registry.clone(),
            ReadRuntimeIdentity {
                package_revision: active.activation_id.clone(),
                schema_fingerprint: active.schema_fingerprint.clone(),
            },
            Arc::new(service),
            Arc::new(AlwaysReady),
            cursors,
        )));
        Self {
            database,
            registry,
            active,
            lock_key,
            app,
            plans,
            pool,
        }
    }

    /// Request the first page of one kind in the given order, then walk to a
    /// continuation deep in the filtered set, and hold both plans to the
    /// declared index. The walk then runs to the last page: a continuation
    /// that seeks must still return every asset of the kind once, in order.
    async fn assert_first_and_deep_pages_seek(&self, sort: Option<&str>, index_id: &str) {
        let order = sort
            .map(|field| format!("&$orderby={field}"))
            .unwrap_or_default();
        let index = self.registry.physical_names().entities["asset"].indexes[index_id].clone();
        let (status, mut body) = send(
            &self.app,
            &format!(
                "/v1/records/assets?accessProfile=reader&$filter=kind%20eq%20'kind-1'{order}&limit={PAGE}"
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["items"].as_array().map(Vec::len), Some(PAGE), "{body}");
        assert_page_seeks(&self.take_plan(), &index, "the first page");
        let mut keys = page_keys(&body, sort);

        for page in 1..=DEEP_PAGES {
            let cursor = body["pageInfo"]["nextCursor"]
                .as_str()
                .unwrap_or_else(|| panic!("page {page} continues: {body}"))
                .to_owned();
            self.take_plan();
            let (status, next) = send(
                &self.app,
                &format!("/v1/records/assets?accessProfile=reader&cursor={cursor}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{next}");
            assert_eq!(next["items"].as_array().map(Vec::len), Some(PAGE), "{next}");
            keys.extend(page_keys(&next, sort));
            body = next;
        }
        assert_page_seeks(&self.take_plan(), &index, "the deep continuation page");

        while let Some(cursor) = body["pageInfo"]["nextCursor"].as_str().map(str::to_owned) {
            let (status, next) = send(
                &self.app,
                &format!("/v1/records/assets?accessProfile=reader&cursor={cursor}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{next}");
            keys.extend(page_keys(&next, sort));
            body = next;
        }
        assert_eq!(keys.len(), ASSETS / 3, "the walk returns the whole kind");
        assert!(
            keys.windows(2).all(|pair| pair[0] < pair[1]),
            "the walk returns each asset once, ordered by the sort value and then the record id"
        );
    }

    /// Walk the bounded reader's region page by page with its count, hold
    /// the first page, a continuation and a lookup to the row-boundary index,
    /// and check that row-level security still returns exactly the region.
    async fn assert_bounded_reads_seek(&self) {
        let index = self.registry.physical_names().entities["site"]
            .indexes
            .get(ROW_BOUNDARY_INDEX)
            .cloned()
            .expect("the compiler emits an index for the reader's row boundary");
        self.take_plan();
        let (status, mut body) = send(
            &self.app,
            &format!("/v1/records/sites?accessProfile=regional-reader&$count=true&limit={PAGE}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["count"], json!(SITES_PER_REGION), "{body}");
        assert_eq!(body["items"].as_array().map(Vec::len), Some(PAGE), "{body}");
        assert_reads_only_the_callers_rows(
            &self.take_plan(),
            &index,
            "the first page and its count",
        );
        let mut codes = region_codes(&body);

        let cursor = body["pageInfo"]["nextCursor"]
            .as_str()
            .unwrap_or_else(|| panic!("the first page continues: {body}"))
            .to_owned();
        let (status, next) = send(
            &self.app,
            &format!("/v1/records/sites?accessProfile=regional-reader&cursor={cursor}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{next}");
        assert_eq!(next["items"].as_array().map(Vec::len), Some(PAGE), "{next}");
        assert_reads_only_the_callers_rows(&self.take_plan(), &index, "the continuation page");
        codes.extend(region_codes(&next));
        body = next;

        while let Some(cursor) = body["pageInfo"]["nextCursor"].as_str().map(str::to_owned) {
            let (status, next) = send(
                &self.app,
                &format!("/v1/records/sites?accessProfile=regional-reader&cursor={cursor}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{next}");
            codes.extend(region_codes(&next));
            body = next;
        }
        self.take_plan();
        let expected = (0..SITES)
            .filter(|n| n % REGIONS == CALLER_REGION)
            .map(site_code)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            codes.iter().cloned().collect::<BTreeSet<_>>(),
            expected,
            "the walk returns every site of the caller's region and no other"
        );
        assert_eq!(
            codes.len(),
            expected.len(),
            "the walk returns each site once"
        );

        let inside = site_code(CALLER_REGION);
        let (status, found) = lookup(&self.app, &inside).await;
        assert_eq!(status, StatusCode::OK, "{found}");
        assert_eq!(
            found["data"]["domainData"]["code"],
            json!(inside),
            "{found}"
        );
        assert_lookup_plan(&self.take_plan(), "a lookup inside the region");
        let (status, outside) = lookup(&self.app, &site_code(CALLER_REGION + 1)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{outside}");
        self.take_plan();
    }

    fn take_plan(&self) -> Vec<Value> {
        std::mem::take(&mut *self.plans.lock().expect("plan lock"))
    }

    async fn cleanup(self) {
        drop(self.app);
        drop(self.pool);
        self.database.cleanup().await;
    }
}

/// The page order of each item: its sort value, when the list is sorted, and
/// its record id. The seeded sort values have one width, and a record id
/// orders as its text does, so the pairs compare as PostgreSQL orders them.
fn page_keys(body: &Value, sort: Option<&str>) -> Vec<(String, String)> {
    body["items"]
        .as_array()
        .expect("response carries items")
        .iter()
        .map(|item| {
            let value = sort.map_or_else(String::new, |field| {
                item["domainData"][field]
                    .as_str()
                    .expect("item sort value")
                    .to_owned()
            });
            let id = item["recordId"].as_str().expect("item id");
            (value, id.to_owned())
        })
        .collect()
}

/// A page that seeks its index is an ordered index scan that stops at the
/// page limit: no node sorts, and no node reads or discards more than a few
/// pages of rows.
fn assert_page_seeks(nodes: &[Value], index: &str, page: &str) {
    assert!(
        nodes.iter().any(|node| {
            node["indexName"].as_str() == Some(index)
                && matches!(
                    node["nodeType"].as_str(),
                    Some("Index Scan" | "Index Only Scan")
                )
        }),
        "{page} scans the declared index {index} in order: {nodes:?}"
    );
    assert!(
        !nodes.iter().any(|node| node["nodeType"]
            .as_str()
            .is_some_and(|node_type| node_type.contains("Sort"))),
        "{page} is served without a sort: {nodes:?}"
    );
    for node in nodes {
        let rows = node["actualRows"].as_f64().unwrap_or(0.0)
            * node["actualLoops"].as_f64().unwrap_or(1.0);
        let discarded = node["rowsRemovedByFilter"].as_f64().unwrap_or(0.0)
            * node["actualLoops"].as_f64().unwrap_or(1.0);
        assert!(
            rows <= ROWS_PER_PAGE_BOUND && discarded <= ROWS_PER_PAGE_BOUND,
            "{page} reads about one page of rows at every plan node: {nodes:?}"
        );
    }
}

/// The bounded reader's pages and count read the caller's rows through the
/// index the compiler emits for its row boundary, which the policies' own
/// boundary comparisons reach: no plan node reads more than the caller's
/// region or discards a row. Without that index, PostgreSQL scans the whole
/// table and the policies discard every row outside the region.
fn assert_reads_only_the_callers_rows(nodes: &[Value], index: &str, page: &str) {
    assert!(!nodes.is_empty(), "{page} records its plan");
    assert!(
        nodes
            .iter()
            .any(|node| node["indexName"].as_str() == Some(index)),
        "{page} reads the row-boundary index {index}: {nodes:?}"
    );
    for node in nodes {
        let loops = node["actualLoops"].as_f64().unwrap_or(1.0);
        let rows = node["actualRows"].as_f64().unwrap_or(0.0) * loops;
        let discarded = node["rowsRemovedByFilter"].as_f64().unwrap_or(0.0) * loops;
        assert!(
            rows <= SITES_PER_REGION as f64 && discarded == 0.0,
            "{page} reads only the caller's rows at every plan node: {nodes:?}"
        );
    }
}

/// A lookup seeks an index and reads about one row at every node.
fn assert_lookup_plan(nodes: &[Value], page: &str) {
    assert_rows_per_node(nodes, page);
    assert!(
        nodes.iter().any(|node| node["nodeType"]
            .as_str()
            .is_some_and(|node_type| node_type.contains("Index"))),
        "{page} seeks an index: {nodes:?}"
    );
}

fn assert_rows_per_node(nodes: &[Value], page: &str) {
    assert!(!nodes.is_empty(), "{page} records its plan");
    for node in nodes {
        let rows = node["actualRows"].as_f64().unwrap_or(0.0)
            * node["actualLoops"].as_f64().unwrap_or(1.0);
        let discarded = node["rowsRemovedByFilter"].as_f64().unwrap_or(0.0)
            * node["actualLoops"].as_f64().unwrap_or(1.0);
        assert!(
            rows <= ROWS_PER_PAGE_BOUND && discarded <= ROWS_PER_PAGE_BOUND,
            "{page} reads about one page of rows at every plan node: {nodes:?}"
        );
    }
}

fn region_codes(body: &Value) -> Vec<String> {
    body["items"]
        .as_array()
        .expect("response carries items")
        .iter()
        .map(|item| {
            assert_eq!(
                item["domainData"]["region"],
                json!(region(CALLER_REGION)),
                "every item is in the caller's region: {item}"
            );
            item["domainData"]["code"]
                .as_str()
                .expect("item code")
                .to_owned()
        })
        .collect()
}

fn compile_registry(sources: &Sources) -> CompiledRegistry {
    let module = parse_module_yaml(sources.module).expect("test module parses");
    let project = parse_project_yaml(&(sources.project)(&module_digest(&module)))
        .expect("test project parses");
    compile_project(&project, &[module], CompileProfile::Production)
        .expect("test Registry compiles")
}

const MODULE: &[u8] = br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1","recordTypes":{
  "asset": {"primaryDataset":"list-page-plan-registry","route":"assets","mutationMode":"mutable","classification":"internal",
   "fields":[{"id":"kind","type":"string","maximumLength":16,"required":true,"classification":"internal"},
             {"id":"code","type":"string","maximumLength":24,"required":true,"classification":"internal"},
             {"id":"status","type":"string","maximumLength":16,"required":true,"classification":"internal"},
             {"id":"priority","type":"string","maximumLength":16,"required":false,"classification":"internal"}],
   "indexes":[{"id":"by-kind","fields":["kind"]},
              {"id":"by-kind-code","fields":["kind","code"]},
              {"id":"by-kind-status","fields":["kind","status"]},
              {"id":"by-kind-priority","fields":["kind","priority"]}],
   "accessProfiles":{"reader": {"requiredScopes":"unrestricted","rowBoundaries":"unrestricted","principalClaim":"principal","operations":["get","list"],
     "readableFields":["kind","code","status","priority"],"filterableFields":["kind"],"sortableFields":["code","status","priority"],"allowCount":true},
     "regional-reader":{"requiredScopes":"unrestricted","rowBoundaries":[{"field":"kind","claim":"kind","operator":"equals"}],"principalClaim":"principal","operations":["get","list"],
     "readableFields":["kind","code","priority"],"filterableFields":["kind"],"sortableFields":["priority"],"allowCount":true}}}}}"#;

/// One site table read by a reader held to its region. The Proposal Action
/// on the same table gives it the Proposal policies a list read cannot match
/// but PostgreSQL combines with the reader's own on every row.
const SITE_MODULE: &[u8] = br#"{"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"core","version":"1"}"#;

const SITE_PROJECT: &str = r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: list-page-plan-registry
  canonicalBaseIri: https://list-page-plan.example.test
  version: "1"
  defaultLanguage: en
package:
  sourceRevision: list-page-plan-source-revision
datasets:
  list-page-plan-registry: {}
manifestProjection:
  accessProfile: regional-reader
  classificationCeiling: internal
  catalog:
    baseUrl: https://list-page-plan.example.test
    title: List Page Plan Registry
    publisher: {id: list-page-plan-registry-authority, name: List Page Plan Publisher}
  authorities: [{id: list-page-plan-registry-authority, name: List Page Plan Publisher}]
  publicServices: [{id: list-page-plan-registry-service, title: List Page Plan Registry, competentAuthority: list-page-plan-registry-authority}]
  datasets:
    - {id: list-page-plan-registry, title: List Page Plan Dataset, owner: List Page Plan Publisher, status: active}
  dataServices:
    - {id: list-page-plan-registry-data-service, title: List Page Plan Registry, endpointUrl: https://list-page-plan.example.test, servesDatasets: [list-page-plan-registry]}
modules:
  core: {version: "1", digest: MODULE_DIGEST}
recordTypes:
  site:
    primaryDataset: list-page-plan-registry
    route: sites
    mutationMode: mutable
    classification: internal
    lookups:
      - {id: by-code, fields: [code]}
    fields:
      - {id: region, type: string, maximumLength: 16, required: true, classification: internal}
      - {id: code, type: string, maximumLength: 24, required: true, classification: internal}
      - {id: label, type: string, maximumLength: 64, required: true, classification: internal}
    constraints:
      - {type: unique, fields: [code]}
actions:
  relabel-site:
    execution:
      mode: proposal
      proposal:
        review: {type: none}
        application: {mode: manual}
        retention: {mode: retain}
    inputs:
      - {id: site, type: reference, target: site, required: true, classification: internal}
      - {id: label, type: string, maximumLength: 64, required: true, classification: internal}
    plan:
      type: fixed
      effects:
        - id: relabel
          target: {fromInput: site}
          operation: patch
          set:
            label: {fromInput: label}
accessProfiles:
  regional-reader:
    default: true
    principalClaim: principal
    requiredScopes: [registry:sites:read]
    permissions:
      records:
        - recordType: site
          operations: [get, list, lookup]
          allowCount: true
          readableFields: [region, code, label]
          lookups:
            - {selector: by-code, valueOrigin: request}
          rowBoundaries:
            - {field: region, claim: region, operator: equals}
      actions:
        - action: relabel-site
          operations: [start]
          targets:
            - recordType: site
              rowBoundaries:
                - {field: region, claim: region, operator: equals}
      proposals:
        - action: relabel-site
          operations: [get, edit, submit, apply]
          party: owner
          readableInputs: [site, label]
          targets:
            - recordType: site
              rowBoundaries:
                - {field: region, claim: region, operator: equals}
"#;

fn site_project_bytes(digest: &str) -> Vec<u8> {
    SITE_PROJECT.replace("MODULE_DIGEST", digest).into_bytes()
}

fn region(n: usize) -> String {
    format!("region-{n:03}")
}

fn site_code(n: usize) -> String {
    format!("site-{n:06}")
}

fn project_bytes(digest: &str) -> Vec<u8> {
    format!(
        r#"{{"datasets":{{"list-page-plan-registry": {{}}}},"apiVersion":"id.registrystack.org/formats/breg/project/v1","kind":"BRegProject","project":{{"id":"list-page-plan-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://list-page-plan.example.test"}},"package":{{"sourceRevision":"{SOURCE_REVISION}"}},"manifestProjection":{{"accessProfile":"reader","classificationCeiling":"internal","catalog":{{"baseUrl":"https://list-page-plan.example.test","title":"List Page Plan Registry","publisher":{{"id":"list-page-plan-registry-authority","name":"List Page Plan Publisher"}}}},"authorities":[{{"id":"list-page-plan-registry-authority","name":"List Page Plan Publisher"}}],"publicServices":[{{"id":"list-page-plan-registry-service","title":"List Page Plan Registry","competentAuthority":"list-page-plan-registry-authority"}}],"datasets":[{{"id":"list-page-plan-registry","title":"List Page Plan Dataset","owner":"List Page Plan Publisher","status":"active"}}],"dataServices":[{{"id":"list-page-plan-registry-data-service","title":"List Page Plan Registry","endpointUrl":"https://list-page-plan.example.test","servesDatasets":["list-page-plan-registry"]}}]}},"modules":{{"core":{{"version":"1","digest":"{digest}"}}}}}}"#
    )
    .into_bytes()
}

fn build_request(sources: &Sources, schema_fingerprint: &str) -> PackageBuildRequest {
    let module = parse_module_yaml(sources.module).expect("package module parses");
    PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint: schema_fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: (sources.project)(&module_digest(&module)),
        },
        modules: vec![PackageModuleSource {
            id: "core".to_owned(),
            path: "source/modules/core/module.yaml".to_owned(),
            bytes: sources.module.to_vec(),
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: match sources.seed {
                Seed::Assets => FIXTURE_JOURNEYS.to_vec(),
                Seed::Sites => SITE_JOURNEYS.to_vec(),
            },
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    }
}

async fn rehearsed_fingerprint(database: &TestDatabase, registry: &CompiledRegistry) -> String {
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("fingerprint transaction starts");
    install_compiled_schema(&transaction, registry, &database.runtime_role)
        .await
        .expect("schema rehearses");
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(registry),
    )
    .await
    .expect("fingerprint computes");
    transaction
        .rollback()
        .await
        .expect("fingerprint rehearsal rolls back");
    task.abort();
    fingerprint
}

/// Three kinds share the assets evenly, so the filter keeps a third of the
/// table. Inside one kind, pairs of assets share a code and thirds share a
/// status: the code order is near-unique and the status order runs through
/// long stretches of equal values, both tie-broken by the record id.
async fn seed_assets(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    active: &ExpectedRegistryIdentity,
) {
    let asset = &registry.entities()["asset"];
    let table = &asset.physical_table;
    let kind = &asset.fields["kind"].physical_name;
    let code = &asset.fields["code"].physical_name;
    let status = &asset.fields["status"].physical_name;
    // The first kind-1 null falls at the end of a page with 99 non-null rows.
    let priority = &asset.fields["priority"].physical_name;
    let revision = &active.activation_id;
    // The superuser session bypasses row security for bulk synthetic rows.
    database
        .admin
        .batch_execute(&format!(
            "SET registry.active_package_revision = '{revision}';
             INSERT INTO registry_data.\"{table}\" (record_id, \"{kind}\", \"{code}\", \"{status}\", \"{priority}\")
             SELECT overlay(overlay(md5('asset-' || n) placing '4' from 13)
                            placing '8' from 17)::uuid,
                    'kind-' || (n % 3),
                    'code-' || lpad((n / 6)::text, 8, '0'),
                    'status-' || ((n / 3) % 3),
                    CASE WHEN (n / 3) % 10 = 9 OR n / 3 = 0 THEN NULL
                         ELSE 'priority-' || ((n / 3) % 3) END
             FROM generate_series(1, {ASSETS}) AS n;
             RESET registry.active_package_revision;
             ANALYZE registry_data.\"{table}\";"
        ))
        .await
        .expect("synthetic assets seed");
}

/// Site `n` lies in region `n % REGIONS`, so each region holds every
/// hundred-and-fiftieth site of the table.
async fn seed_sites(
    database: &TestDatabase,
    registry: &CompiledRegistry,
    active: &ExpectedRegistryIdentity,
) {
    let site = &registry.entities()["site"];
    let table = &site.physical_table;
    let region = &site.fields["region"].physical_name;
    let code = &site.fields["code"].physical_name;
    let label = &site.fields["label"].physical_name;
    let revision = &active.activation_id;
    // The superuser session bypasses row security for bulk synthetic rows.
    database
        .admin
        .batch_execute(&format!(
            "SET registry.active_package_revision = '{revision}';
             INSERT INTO registry_data.\"{table}\" (record_id, \"{region}\", \"{code}\", \"{label}\")
             SELECT overlay(overlay(md5('site-' || n) placing '4' from 13)
                            placing '8' from 17)::uuid,
                    'region-' || lpad((n % {REGIONS})::text, 3, '0'),
                    'site-' || lpad(n::text, 6, '0'),
                    'label-' || n
             FROM generate_series(0, {SITES} - 1) AS n;
             RESET registry.active_package_revision;
             ANALYZE registry_data.\"{table}\";"
        ))
        .await
        .expect("synthetic sites seed");
}

async fn send(app: &axum::Router, uri: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .expect("bounded synthetic request");
    respond(app, request).await
}

async fn lookup(app: &axum::Router, code: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/records/sites:lookup?accessProfile=regional-reader")
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", format!("lookup-{code}"))
        .body(Body::from(
            json!({"selector": "by-code", "values": {"code": code}}).to_string(),
        ))
        .expect("bounded synthetic lookup");
    respond(app, request).await
}

/// Answer as a caller in one region and one asset kind.
async fn respond(app: &axum::Router, mut request: Request<Body>) -> (StatusCode, Value) {
    request.extensions_mut().insert(
        VerifiedRequestClaims::authenticated(
            "principal",
            "test-principal",
            BTreeSet::from(["registry:sites:read".to_owned()]),
            None,
            BTreeMap::from([
                (
                    "region".to_owned(),
                    VerifiedClaimValue::direct_string(region(CALLER_REGION)).expect("region claim"),
                ),
                (
                    "kind".to_owned(),
                    VerifiedClaimValue::direct_string("kind-1".to_owned()).expect("kind claim"),
                ),
            ]),
        )
        .expect("verified request claims"),
    );
    let response = app.clone().call(request).await.expect("router response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("bounded body");
    (
        status,
        serde_json::from_slice(&bytes).expect("JSON response"),
    )
}

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}
