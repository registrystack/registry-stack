// SPDX-License-Identifier: Apache-2.0
//! Explicit load measurement, separate from the correctness journeys.
#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use chrono::{Datelike, Days, Utc};
use registry_breg::{
    api::{
        router, set_request_deadline_for_test, HttpService, ReadRuntimeIdentity, ReadinessProbe,
        ServiceFuture, VerifiedRequestClaims,
    },
    compiler::{compile_project, CompileProfile},
    contract::parse_project_json,
    cursor::CursorCodec,
    postgres::{
        initialize_compiled_registry_state_for_test, install_compiled_schema,
        PostgresRecordReadService, PostgresStatisticsService, RegistryLockKey,
        RegistryStateTestIdentity,
    },
    statistics::{
        apply_protected_disclosure, canonical_document, CellDisclosureInput, CellValue,
        Contributor, DisclosureMethod, StatisticsDocument,
    },
};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tower::Service as _;
use zeroize::Zeroizing;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit one-million-unit measurement; run with --ignored --nocapture"]
async fn million_unit_three_dimension_statistics_measurement() {
    let source = json!({"datasets":{"load": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"statistics-load","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://load.example.test","timezone":"UTC"},
        "recordTypes":{"unit": {"route":"units","primaryDataset":"load","mutationMode":"mutable",
            "fields":[
                {"id":"active","type":"boolean","required":true,"classification":"internal"},
                {"id":"category","type":"vocabulary-code","vocabulary":"category","required":true,"classification":"internal"},
                {"id":"region","type":"vocabulary-code","vocabulary":"region","required":true,"classification":"internal"},
                {"id":"event-date","type":"date","required":true,"classification":"internal"}]}},
        "vocabularies":{"category": {"values":["a","b","c","d"]}, "region": {"values":["north","south","east","west"]}},
        "accessProfiles":{"publisher": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
            "recordType":"unit","operations":["list"],"allowCount":true,"rowBoundaries":"unrestricted",
            "readableFields":["active","category","region","event-date"],
            "filterableFields":["active","category","region","event-date"]}],"datasets":[{"dataset":"units-by-category","operations":["read-live","publish","read-releases"]}]}},
            "reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{
                "datasets":[
                    {"dataset":"units-by-category","operations":["read-releases"]}
                ]
            }}},
        "statisticalDatasets":{"units-by-category": {"recordType":"unit","population":{"field":"active","isNull":false},
            "period":{"type":"flow","field":"event-date","granularity":"month","firstPeriod":"2025-01"},
            "dimensions":["active","category","region"],
            "disclosure":{"type":"minimum-count-and-rounding","minimumCount":5,"roundingBase":5,"contributor":{"type":"each-record"}}}}
    });
    let LoadRegistry {
        database,
        migration_task,
        mut app,
        claims,
        period,
        seed_elapsed,
        ..
    } = load_registry(&source, |column| {
        (
            vec![
                column("active"),
                column("category"),
                column("region"),
                column("event-date"),
            ],
            "(i%2=0),
            (ARRAY['a','b','c','d'])[(i/2)%4+1],
            (ARRAY['north','south','east','west'])[(i/8)%4+1],$1::date",
        )
    })
    .await;
    let mut request = Request::builder().uri(format!("/v1/statistics/units-by-category:live?accessProfile=publisher&from={period}&to={period}")).body(Body::empty()).unwrap();
    request.extensions_mut().insert(claims.clone());
    let start = Instant::now();
    let response = app.call(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let live: StatisticsDocument = serde_json::from_slice(&bytes).unwrap();
    let live_elapsed = start.elapsed();
    let total = &live.table("_total").unwrap().cells[0];
    assert_eq!(total.value, Some(CellValue::Count(1_000_000)));
    assert_eq!(live.cell_count(), 75);
    let mut disclosed = live.clone();
    let start = Instant::now();
    for table in &mut disclosed.tables {
        let inputs = vec![CellDisclosureInput::default(); table.cells.len()];
        apply_protected_disclosure(
            &mut table.cells,
            &inputs,
            &DisclosureMethod::MinimumCountAndRounding {
                minimum_count: 5,
                rounding_base: 5,
                contributor: Contributor::EachRecord,
            },
            &[],
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    }
    let disclosure_elapsed = start.elapsed();
    let start = Instant::now();
    let encoded = canonical_document(&disclosed).unwrap();
    let encoding_elapsed = start.elapsed();
    let start = Instant::now();
    let mut request = Request::builder()
        .method("POST")
        .uri(format!(
            "/v1/statistics/units-by-category/releases/{period}/versions?accessProfile=publisher"
        ))
        .header("content-type", "application/json")
        .header("idempotency-key", "million-units-measurement-1")
        .body(Body::from(r#"{"status":"final"}"#))
        .unwrap();
    request.extensions_mut().insert(claims);
    let response = app.call(request).await.unwrap();
    let publish_elapsed = start.elapsed();
    assert_eq!(response.status(), StatusCode::CREATED);
    println!(
        "statistics_load units=1000000 dimensions=3 cells={} seed_ms={:.3} live_compute_ms={:.3} publication_ms={:.3} disclosure_us={:.3} canonical_encoding_us={:.3} encoded_bytes={}",
        live.cell_count(),
        seed_elapsed.as_secs_f64() * 1000.,
        live_elapsed.as_secs_f64() * 1000.,
        publish_elapsed.as_secs_f64() * 1000.,
        disclosure_elapsed.as_secs_f64() * 1_000_000.,
        encoding_elapsed.as_secs_f64() * 1_000_000.,
        encoded.len()
    );
    migration_task.abort();
    drop(app);
    database.cleanup().await;
}

struct AlwaysReady;
impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

struct LoadRegistry {
    database: postgres_harness::TestDatabase,
    migration_task: tokio::task::JoinHandle<()>,
    app: axum::Router,
    /// `app` over a service that keeps the plan of every computation.
    explaining: axum::Router,
    plans: Arc<Mutex<Vec<Value>>>,
    claims: VerifiedRequestClaims,
    period: String,
    seed_elapsed: Duration,
}

/// A registry over one million `unit` Records of the last ended month. `seed`
/// names the physical columns and the expression over the row number `i` that
/// fills them, `$1` being the date.
async fn load_registry(
    source: &Value,
    seed: impl FnOnce(&dyn Fn(&str) -> String) -> (Vec<String>, &'static str),
) -> LoadRegistry {
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let compiled = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
    let database = postgres_harness::TestDatabase::create(4).await;
    database.provision_policy_roles(&compiled).await;
    let (migration, migration_task) = database.connect_migration().await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            package_id: "statistics-load",
            database_id: "statistics-load-db",
            label: "load-measurement",
        },
    )
    .await
    .unwrap();
    let today = Utc::now().date_naive();
    let date = today
        .with_day(1)
        .unwrap()
        .checked_sub_days(Days::new(1))
        .unwrap();
    let period = date.format("%Y-%m").to_string();
    let entity = &compiled.entities()["unit"];
    let quoted = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
    let table = quoted(&entity.physical_table);
    let (columns, values) = seed(&|field| quoted(&entity.fields[field].physical_name));
    let columns = columns.join(",");
    // An administrator-owned synthetic seed avoids timing one million application writes.
    // The computations still use the ordinary runtime role and read policy.
    let seed_started = Instant::now();
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.{table}
        (record_id,record_revision,record_lifecycle,active_package_revision,{columns})
        SELECT md5(i::text)::uuid,1,'active',$2::text,{values}
        FROM generate_series(1,{UNITS}) i"
            ),
            &[&date, &identity.activation_id],
        )
        .await
        .unwrap();
    migration
        .batch_execute(&format!("ANALYZE registry_data.{table}"))
        .await
        .unwrap();
    let seed_elapsed = seed_started.elapsed();
    let audit =
        database.audit(AuditProfile::production_from_secret_bytes(vec![0x75; 32].into()).unwrap());
    let lock_key = RegistryLockKey::derive("statistics-load").unwrap();
    let pool = database.runtime_config.build_pool().unwrap();
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x76; 32]), Duration::from_secs(300)).unwrap(),
    );
    let records = Arc::new(PostgresRecordReadService::new(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit.clone(),
        cursors.clone(),
    ));
    let statistics = PostgresStatisticsService::new(
        pool,
        compiled.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit,
    );
    let plans = Arc::new(Mutex::new(Vec::new()));
    let serve = |statistics: PostgresStatisticsService| {
        router(Arc::new(
            HttpService::new(
                compiled.clone(),
                ReadRuntimeIdentity {
                    package_revision: identity.activation_id.clone(),
                    schema_fingerprint: identity.schema_fingerprint.clone(),
                },
                records.clone(),
                Arc::new(AlwaysReady),
                cursors.clone(),
            )
            .with_statistics(Arc::new(statistics)),
        ))
    };
    let explaining = serve(
        statistics
            .clone()
            .with_computation_plans_for_test(plans.clone()),
    );
    let app = serve(statistics);
    let claims = VerifiedRequestClaims::authenticated(
        "principal",
        "load-publisher",
        Default::default(),
        None,
        Default::default(),
    )
    .unwrap();
    LoadRegistry {
        database,
        migration_task,
        app,
        explaining,
        plans,
        claims,
        period,
        seed_elapsed,
    }
}

const UNITS: usize = 1_000_000;
/// The most cells one release may hold.
const CELL_BOUND: usize = 10_000;

/// One release at the cell bound over one million units, for a count and for a
/// median. It asserts correctness only and prints one line for each dataset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit one-million-unit measurement at the cell bound; run with --ignored --nocapture"]
async fn million_unit_release_at_the_cell_bound_measurement() {
    let codes = |prefix: &str, count: usize| {
        (0..count)
            .map(|index| format!("{prefix}{index:02}"))
            .collect::<Vec<_>>()
    };
    let fields = [
        "district",
        "facility",
        "age-band",
        "sex",
        "amount",
        "event-date",
    ];
    let vocabulary = |id: &str| json!({"id":id,"type":"vocabulary-code","vocabulary":id,"required":true,"classification":"public"});
    let dataset = |dimensions: Value, measures: Value, disclosure: Value| {
        json!({"recordType":"unit","population":{"field":"amount","atLeast":0},
            "period":{"type":"flow","field":"event-date","granularity":"month","firstPeriod":"2025-01"},
            "dimensions":dimensions,"measures":measures,"disclosure":disclosure})
    };
    let source = json!({"datasets":{"load": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"statistics-load","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://load.example.test","timezone":"UTC"},
        "recordTypes":{"unit": {"route":"units","primaryDataset":"load","mutationMode":"mutable","classification":"public",
            "fields":[
                vocabulary("district"), vocabulary("facility"), vocabulary("age-band"), vocabulary("sex"),
                {"id":"amount","type":"int64","required":true,"classification":"public"},
                {"id":"event-date","type":"date","required":true,"classification":"public"}]}},
        "vocabularies":{
            "district": {"values":codes("d", 24)}, "facility": {"values":codes("f", 19)},
            "age-band": {"values":codes("a", 19)}, "sex": {"values":codes("s", 9)}},
        "accessProfiles":{
            "publisher": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{
                "records":[{"recordType":"unit","operations":["list"],"allowCount":true,
                    "rowBoundaries":"unrestricted","readableFields":fields,"filterableFields":fields}],
                "datasets":[
                    {"dataset":"count-at-bound","operations":["publish","read-releases"]},
                    {"dataset":"median-at-bound","operations":["publish","read-releases"]}]}}},
        "statisticalDatasets":{
            // 25 * 20 * 20 * 1 measure = 10,000 cells.
            "count-at-bound": dataset(
                json!(["district","facility","age-band"]),
                json!({"count": {"type":"count"}}),
                json!({"type":"minimum-count-and-rounding","minimumCount":5,"roundingBase":5,"contributor":{"type":"each-record"}})),
            // 25 * 20 * 10 * 2 measures = 10,000 cells, half of them medians.
            "median-at-bound": dataset(
                json!(["district","facility","sex"]),
                json!({"count": {"type":"count"},
                    "median": {"type":"percentile","field":"amount","percentile":50,"scale":1}}),
                json!({"type":"exact-public-values"}))}
    });
    let mut load = load_registry(&source, |column| {
        (
            fields.iter().map(|field| column(field)).collect(),
            "'d' || lpad(((i - 1) % 24)::text, 2, '0'),
             'f' || lpad(((i - 1) / 24 % 19)::text, 2, '0'),
             'a' || lpad(((i - 1) / 456 % 19)::text, 2, '0'),
             's' || lpad(((i - 1) / 456 % 9)::text, 2, '0'),
             (i - 1) % 1000 + 1, $1::date",
        )
    })
    .await;
    let settings = load
        .database
        .admin
        .query(
            "SELECT name, pg_catalog.current_setting(name)
               FROM unnest(ARRAY['server_version', 'work_mem', 'shared_buffers',
                                 'max_parallel_workers_per_gather', 'jit']) AS name",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get::<_, String>(0), json!(row.get::<_, String>(1))))
        .collect::<serde_json::Map<_, _>>();
    for (dataset, median) in [("count-at-bound", None), ("median-at-bound", Some("500.5"))] {
        let measurement = measure_release(&mut load, dataset, median, &settings).await;
        println!("STATISTICS_MEASUREMENT {measurement}");
    }
    load.migration_task.abort();
    drop(load.app);
    drop(load.explaining);
    load.database.cleanup().await;
}

async fn measure_release(
    load: &mut LoadRegistry,
    dataset: &str,
    median: Option<&str>,
    settings: &serde_json::Map<String, Value>,
) -> Value {
    // A dry run computes what the publication computes, so its plan is the
    // publication's and the timed publication runs without `EXPLAIN`.
    let request = release_request(load, dataset, "versions:dry-run");
    let response = load.explaining.call(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let plan = load.plans.lock().unwrap().pop().expect("one computation");
    let root = &plan[0]["Plan"];
    let mut nodes = BTreeSet::new();
    let mut sorts = BTreeSet::new();
    collect_plan_nodes(root, &mut nodes, &mut sorts);

    let request = release_request(load, dataset, "versions");
    reset_peak_resident_bytes();
    let start = Instant::now();
    let response = load.app.call(request).await.unwrap();
    let publication = start.elapsed();
    let peak_resident_bytes = peak_resident_bytes();
    assert_eq!(response.status(), StatusCode::CREATED);

    let mut request = Request::builder()
        .uri(format!(
            "/v1/statistics/{dataset}/releases/{}?accessProfile=publisher",
            load.period
        ))
        .body(Body::empty())
        .unwrap();
    request.extensions_mut().insert(load.claims.clone());
    let response = load.app.call(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let stored = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let document: StatisticsDocument = serde_json::from_slice(&stored).unwrap();
    assert_eq!(document.cell_count(), CELL_BOUND);
    let total = |measure: &str| {
        document
            .table("_total")
            .unwrap()
            .cells
            .iter()
            .find(|cell| cell.measure == measure)
            .unwrap()
            .value
            .clone()
    };
    assert_eq!(total("count"), Some(CellValue::Count(UNITS as u64)));
    if let Some(median) = median {
        assert_eq!(total("median"), Some(CellValue::Decimal(median.to_owned())));
    }
    json!({
        "dataset": dataset,
        "units": UNITS,
        "cells": document.cell_count(),
        "postgres": settings,
        "planNodes": nodes,
        "sortMethods": sorts,
        "temporaryBlocksRead": root["Temp Read Blocks"],
        "temporaryBlocksWritten": root["Temp Written Blocks"],
        "statementMilliseconds": plan[0]["Execution Time"],
        "publicationMilliseconds": publication.as_millis() as u64,
        "storedDocumentBytes": stored.len(),
        "peakResidentBytes": peak_resident_bytes,
    })
}

/// A release request with the longest budget a request can have, so a slow run
/// still records its time.
fn release_request(load: &LoadRegistry, dataset: &str, operation: &str) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!(
            "/v1/statistics/{dataset}/releases/{}/{operation}?accessProfile=publisher",
            load.period
        ))
        .header("content-type", "application/json")
        .header("idempotency-key", format!("measurement-{dataset}"))
        .body(Body::from(r#"{"status":"final"}"#))
        .unwrap();
    request.extensions_mut().insert(load.claims.clone());
    set_request_deadline_for_test(
        &mut request,
        tokio::time::Instant::now() + Duration::from_secs(30),
    );
    request
}

/// The node types of a plan, and the method and space of each sort, its
/// parallel workers included.
fn collect_plan_nodes(node: &Value, nodes: &mut BTreeSet<String>, sorts: &mut BTreeSet<String>) {
    if let Some(kind) = node["Node Type"].as_str() {
        nodes.insert(kind.to_owned());
    }
    let workers = node["Workers"].as_array().into_iter().flatten();
    for sorted in std::iter::once(node).chain(workers) {
        if let Some(method) = sorted["Sort Method"].as_str() {
            let space = sorted["Sort Space Type"].as_str().unwrap_or("unknown");
            sorts.insert(format!("{method} ({space})"));
        }
    }
    for child in node["Plans"].as_array().into_iter().flatten() {
        collect_plan_nodes(child, nodes, sorts);
    }
}

/// Start a fresh peak for [`peak_resident_bytes`]. Linux only.
fn reset_peak_resident_bytes() {
    if cfg!(target_os = "linux") {
        std::fs::write("/proc/self/clear_refs", "5").expect("the peak resident size resets");
    }
}

/// The peak resident memory of this test process since the last reset, or
/// `None` where the platform has no `/proc`.
fn peak_resident_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
    let kibibytes = line.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    Some(kibibytes * 1024)
}
