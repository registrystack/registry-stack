// SPDX-License-Identifier: Apache-2.0
//! Statistical series continuity across code list changes, per-period fixed code
//! lists, grow-only lists, and single-served-series protection on real PostgreSQL.

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;
#[path = "support/statistics_tables.rs"]
#[allow(dead_code)]
mod statistics_tables;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, Response, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedRequestClaims,
};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::cursor::CursorCodec;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema, ExpectedRegistryIdentity,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresStatisticsService,
    RegistryLockKey, RegistryStateTestIdentity, StatisticsPublishPause,
};
use registry_breg::statistics::code_list_digest;
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use tower::Service as _;
use zeroize::Zeroizing;

const PACKAGE_ID: &str = "statistics-series-registry";
const DATABASE_ID: &str = "statistics-series-database";
const PROTECTED_DATASET: &str = "units-by-district";
const EXACT_DATASET: &str = "public-units-by-district";

fn registry_source(districts: &[&str], rounding_base: u64) -> Value {
    let fields = json!(["code", "district", "reported-on"]);
    let datasets = |ops: Value| {
        json!([
            {"dataset": PROTECTED_DATASET, "operations": ops},
            {"dataset": EXACT_DATASET, "operations": ops},
        ])
    };
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": PACKAGE_ID,
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://statistics-series.example.test",
            "timezone": "UTC"
        },
        "datasets": {"series": {}},
        "vocabularies": {
            "districts": {"values": districts}
        },
        "recordTypes": {
            "unit": {
                "primaryDataset": "series",
                "route": "units",
                "mutationMode": "mutable",
                "classification": "public",
                "fields": [
                    {"id": "code", "type": "string", "maximumLength": 64, "required": true, "classification": "public"},
                    {"id": "district", "type": "vocabulary-code", "vocabulary": "districts", "required": true, "classification": "public"},
                    {"id": "reported-on", "type": "date", "required": true, "classification": "public"}
                ]
            }
        },
        "accessProfiles": {
            "operator": {
                "principalClaim": "principal",
                "requiredScopes": ["series:operate"],
                "permissions": {
                    "records": [{
                        "recordType": "unit",
                        "operations": ["create", "get", "list", "patch"],
                        "readableFields": fields,
                        "writableFields": fields,
                        "filterableFields": fields,
                        "allowCount": true,
                        "rowBoundaries": "unrestricted"
                    }]
                }
            },
            "publisher": {
                "principalClaim": "principal",
                "requiredScopes": ["series:publish"],
                "permissions": {
                    "records": [{
                        "recordType": "unit",
                        "operations": ["list"],
                        "readableFields": fields,
                        "filterableFields": fields,
                        "allowCount": true,
                        "rowBoundaries": "unrestricted"
                    }],
                    "datasets": datasets(json!(["publish", "read-releases"]))
                }
            },
            "reader": {
                "principalClaim": "principal",
                "requiredScopes": ["series:read"],
                "permissions": {
                    "datasets": datasets(json!(["read-releases"]))
                }
            }
        },
        "statisticalDatasets": {
            (PROTECTED_DATASET): {
                "recordType": "unit",
                "population": "code ne null",
                "period": {
                    "type": "flow",
                    "field": "reported-on",
                    "granularity": "month",
                    "firstPeriod": "2025-01"
                },
                "dimensions": ["district"],
                "disclosure": {
                    "type": "minimum-count-and-rounding",
                    "minimumCount": 3,
                    "roundingBase": rounding_base,
                    "contributor": {"type": "each-record"}
                }
            },
            (EXACT_DATASET): {
                "recordType": "unit",
                "population": "code ne null",
                "period": {
                    "type": "flow",
                    "field": "reported-on",
                    "granularity": "month",
                    "firstPeriod": "2025-01"
                },
                "dimensions": ["district"],
                "disclosure": {"type": "exact-public-values"}
            }
        }
    })
}

fn compile_source(source: &Value) -> Arc<registry_breg::CompiledRegistry> {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap()).expect("parses");
    Arc::new(compile_project(&project, &[], CompileProfile::Authoring).expect("compiles"))
}

struct SeriesFixture {
    database: TestDatabase,
    migration: tokio_postgres::Client,
    migration_task: tokio::task::JoinHandle<()>,
    identity: ExpectedRegistryIdentity,
    registry: Arc<registry_breg::CompiledRegistry>,
    app: axum::Router,
}

impl SeriesFixture {
    async fn start(districts: &[&str], rounding_base: u64) -> Self {
        let compiled = compile_source(&registry_source(districts, rounding_base));
        let database = TestDatabase::create(4).await;
        let (migration, migration_task) = database.connect_migration().await;
        install_compiled_schema(&migration, &compiled, &database.runtime_role)
            .await
            .expect("compiled schema installs");
        let identity = initialize_compiled_registry_state_for_test(
            &migration,
            &database.runtime_role,
            &compiled,
            RegistryStateTestIdentity {
                package_id: PACKAGE_ID,
                database_id: DATABASE_ID,
                label: "package-statistics-series-1",
            },
        )
        .await
        .expect("runtime identity initializes");
        let app = build_router(&database, compiled.clone(), identity.clone(), None);
        Self {
            database,
            migration,
            migration_task,
            identity,
            registry: compiled,
            app,
        }
    }

    /// Replace the served compiled registry on the same database and update the
    /// stored `district` vocabulary CHECK constraint so records using added
    /// codes can be inserted through the HTTP API.
    async fn switch_project(
        &mut self,
        source: Value,
        districts_for_check: &[&str],
        pause: Option<StatisticsPublishPause>,
    ) {
        let entity = &self.registry.entities()["unit"];
        let table = format!("registry_data.{}", entity.physical_table);
        let district_col = &entity
            .stored_fields
            .iter()
            .find(|field| field.logical.id == "district")
            .expect("district stored field")
            .physical_name;
        let constraints = self
            .migration
            .query(
                "SELECT conname
                   FROM pg_constraint
                  WHERE conrelid = $1::text::regclass
                    AND contype = 'c'
                    AND pg_get_constraintdef(oid) LIKE $2",
                &[&table, &format!("%{district_col}%")],
            )
            .await
            .expect("district check constraints inspect");
        for row in constraints {
            let name: String = row.get(0);
            self.migration
                .batch_execute(&format!(
                    "ALTER TABLE {table} DROP CONSTRAINT \"{}\"",
                    name.replace('"', "\"\"")
                ))
                .await
                .expect("old district constraint drops");
        }
        let allowed = districts_for_check
            .iter()
            .map(|code| format!("'{}'", code.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(", ");
        self.migration
            .batch_execute(&format!(
                "ALTER TABLE {table} ADD CONSTRAINT unit_district_vocab_chk CHECK (\"{district_col}\" IN ({allowed}))"
            ))
            .await
            .expect("new district constraint adds");
        let compiled = compile_source(&source);
        self.app = build_router(
            &self.database,
            compiled.clone(),
            self.identity.clone(),
            pause,
        );
        self.registry = compiled;
    }

    async fn create_unit(&self, code: &str, district: &str, reported_on: &str) {
        let response = send(
            &self.app,
            Method::POST,
            "/v1/records/units?accessProfile=operator",
            claims("operator-1", "series:operate"),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", &format!("create-unit-{code}")),
            ],
            serde_json::to_vec(&json!({
                "data": {
                    "code": code,
                    "district": district,
                    "reportedOn": reported_on,
                }
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "create unit {code}: {}",
            body_text(response).await
        );
    }

    async fn publish(
        &self,
        dataset: &str,
        period: &str,
        status: &str,
        key: &str,
    ) -> Response<Body> {
        send(
            &self.app,
            Method::POST,
            &format!("/v1/statistics/{dataset}/releases/{period}/versions?accessProfile=publisher"),
            claims("publisher-1", "series:publish"),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", key),
            ],
            serde_json::to_vec(&json!({"status": status})).unwrap(),
        )
        .await
    }

    async fn dry_run(&self, dataset: &str, period: &str, status: &str) -> Response<Body> {
        send(
            &self.app,
            Method::POST,
            &format!(
                "/v1/statistics/{dataset}/releases/{period}/versions:dry-run?accessProfile=publisher"
            ),
            claims("publisher-1", "series:publish"),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({"status": status})).unwrap(),
        )
        .await
    }

    async fn withdraw(
        &self,
        dataset: &str,
        period: &str,
        version: u64,
        key: &str,
    ) -> Response<Body> {
        send(
            &self.app,
            Method::POST,
            &format!(
                "/v1/statistics/{dataset}/releases/{period}/versions/{version}/withdrawal?accessProfile=publisher"
            ),
            claims("publisher-1", "series:publish"),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", key),
            ],
            serde_json::to_vec(&json!({"reason": "source-data-error"})).unwrap(),
        )
        .await
    }

    async fn get(&self, uri: &str) -> Response<Body> {
        send(
            &self.app,
            Method::GET,
            uri,
            claims("reader-1", "series:read"),
            &[],
            Vec::new(),
        )
        .await
    }

    async fn header_code_lists(&self, dataset: &str, period: &str, version: i64) -> Value {
        let row = self
            .database
            .admin
            .query_one(
                "SELECT code_lists
                   FROM registry_internal.registry_statistical_release_versions
                  WHERE dataset_id = $1 AND period_code = $2 AND release_version = $3",
                &[&dataset, &period, &version],
            )
            .await
            .expect("release header reads");
        row.get::<_, tokio_postgres::types::Json<Value>>(0).0
    }

    async fn finish(self) {
        self.migration_task.abort();
        self.database.cleanup().await;
    }
}

fn build_router(
    database: &TestDatabase,
    compiled: Arc<registry_breg::CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
    pause: Option<StatisticsPublishPause>,
) -> axum::Router {
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x73; 32].into())
            .expect("audit profile is keyed"),
    );
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x32; 32]), Duration::from_secs(300))
            .expect("cursor key is valid"),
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
    let mutations = Arc::new(PostgresRecordMutationService::new(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        "statistics-series-instance",
        lock_key,
        Duration::from_secs(2),
        audit.clone(),
    ));
    let mut statistics = PostgresStatisticsService::new(
        pool,
        compiled.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit,
    );
    if let Some(pause) = pause {
        statistics = statistics.with_publish_pause_for_test(pause);
    }
    router(Arc::new(
        HttpService::new(
            compiled,
            ReadRuntimeIdentity {
                package_revision: identity.activation_id,
                schema_fingerprint: identity.schema_fingerprint,
            },
            records,
            Arc::new(AlwaysReady),
            cursors,
        )
        .with_postgres_mutations(mutations)
        .with_statistics(Arc::new(statistics)),
    ))
}

fn claims(subject: &str, scope: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "principal",
        subject,
        BTreeSet::from([scope.to_owned()]),
        None,
        BTreeMap::new(),
    )
    .expect("claims are valid")
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    principal: VerifiedRequestClaims,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Response<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(Body::from(body)).expect("request builds");
    request.extensions_mut().insert(principal);
    app.clone()
        .call(request)
        .await
        .expect("router service is infallible")
}

async fn body_json(response: Response<Body>) -> Value {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body reads");
    serde_json::from_slice(&bytes).expect("body is JSON")
}

async fn body_text(response: Response<Body>) -> String {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("body reads");
    String::from_utf8_lossy(&bytes).into_owned()
}

struct AlwaysReady;
impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn expected_district_code_lists(codes: &[&str]) -> Value {
    let owned: Vec<String> = codes.iter().map(|c| (*c).to_owned()).collect();
    let digest = code_list_digest(&owned).expect("digest computes");
    json!({
        "district": {
            "vocabulary": "districts",
            "codes": codes,
            "digest": digest,
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adding_a_code_keeps_the_series_and_records_each_periods_code_list() {
    let mut fixture = SeriesFixture::start(&["north", "south"], 5).await;
    for index in 0..5 {
        fixture
            .create_unit(&format!("p1-north-{index}"), "north", "2025-01-10")
            .await;
    }
    fixture
        .create_unit("p1-south-0", "south", "2025-01-12")
        .await;

    let p1 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "p1-v1")
        .await;
    assert_eq!(p1.status(), StatusCode::CREATED);
    let p1_header = body_json(p1).await;
    let series_digest = p1_header["definitionDigest"]
        .as_str()
        .expect("definitionDigest")
        .to_owned();

    // Add "east" to the vocabulary: the definition digest stays the same.
    fixture
        .switch_project(
            registry_source(&["north", "south", "east"], 5),
            &["north", "south", "east"],
            None,
        )
        .await;
    assert_eq!(
        fixture.registry.statistical_datasets()[PROTECTED_DATASET].definition_digest,
        series_digest
    );

    for index in 0..4 {
        fixture
            .create_unit(&format!("p2-east-{index}"), "east", "2025-02-05")
            .await;
    }
    let p2 = fixture
        .publish(PROTECTED_DATASET, "2025-02", "final", "p2-v1")
        .await;
    assert_eq!(p2.status(), StatusCode::CREATED);
    let p2_header = body_json(p2).await;
    assert_eq!(p2_header["definitionDigest"], series_digest);

    // Both periods are served by the series read under the one active digest.
    let series = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases:series?accessProfile=reader&from=2025-01&to=2025-02"
        ))
        .await;
    assert_eq!(series.status(), StatusCode::OK);
    let series = body_json(series).await;
    assert_eq!(series["dataset"]["definitionDigest"], series_digest);
    assert_eq!(series["periods"][0]["code"], "2025-01");
    assert_eq!(series["periods"][0]["version"]["version"], 1);
    assert_eq!(series["periods"][1]["code"], "2025-02");
    assert_eq!(series["periods"][1]["version"]["version"], 1);
    let p1_districts: Vec<&str> = statistics_tables::table_cells(&series, "district")
        .iter()
        .filter(|cell| cell["period"] == "2025-01")
        .map(|cell| cell["dimensions"]["district"].as_str().unwrap())
        .collect();
    let p2_districts: Vec<&str> = statistics_tables::table_cells(&series, "district")
        .iter()
        .filter(|cell| cell["period"] == "2025-02")
        .map(|cell| cell["dimensions"]["district"].as_str().unwrap())
        .collect();
    assert_eq!(p1_districts, vec!["north", "south"]);
    assert_eq!(p2_districts, vec!["north", "south", "east"]);
    let total_periods: Vec<&str> = statistics_tables::total_cells(&series)
        .iter()
        .map(|cell| cell["period"].as_str().unwrap())
        .collect();
    assert_eq!(total_periods, vec!["2025-01", "2025-02"]);

    // Both periods appear in the release list under the one active digest.
    let list = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases?accessProfile=reader"
        ))
        .await;
    assert_eq!(list.status(), StatusCode::OK);
    let items = body_json(list).await["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["period"], "2025-02");
    assert_eq!(items[1]["period"], "2025-01");
    assert_eq!(items[0]["definitionDigest"], series_digest);
    assert_eq!(items[1]["definitionDigest"], series_digest);

    // Period 1's header and document carry the short list; period 2's carry the long one.
    assert_eq!(
        fixture
            .header_code_lists(PROTECTED_DATASET, "2025-01", 1)
            .await,
        expected_district_code_lists(&["north", "south"])
    );
    assert_eq!(
        fixture
            .header_code_lists(PROTECTED_DATASET, "2025-02", 1)
            .await,
        expected_district_code_lists(&["north", "south", "east"])
    );
    let p1_doc = body_json(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases/2025-01/versions/1?accessProfile=reader"
            ))
            .await,
    )
    .await;
    let p2_doc = body_json(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases/2025-02/versions/1?accessProfile=reader"
            ))
            .await,
    )
    .await;
    assert_eq!(p1_doc["dimensions"][0]["codes"], json!(["north", "south"]));
    assert_eq!(
        p2_doc["dimensions"][0]["codes"],
        json!(["north", "south", "east"])
    );

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn correction_of_a_period_uses_its_fixed_list_and_rejects_a_unit_with_a_newer_code() {
    let mut fixture = SeriesFixture::start(&["north", "south"], 5).await;
    for index in 0..5 {
        fixture
            .create_unit(&format!("p1-north-{index}"), "north", "2025-01-10")
            .await;
    }
    let v1 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "p1-v1")
        .await;
    assert_eq!(v1.status(), StatusCode::CREATED);

    // Grow the vocabulary after period 1 was published.
    fixture
        .switch_project(
            registry_source(&["north", "south", "east"], 5),
            &["north", "south", "east"],
            None,
        )
        .await;
    for index in 5..10 {
        fixture
            .create_unit(&format!("p1-north-{index}"), "north", "2025-01-15")
            .await;
    }

    // Dry run of period 1 computes on the short list fixed by v1.
    let preview = fixture.dry_run(PROTECTED_DATASET, "2025-01", "final").await;
    assert_eq!(preview.status(), StatusCode::OK);
    let preview_doc = body_json(preview).await["document"].clone();
    assert_eq!(
        preview_doc["dimensions"][0]["codes"],
        json!(["north", "south"])
    );
    let preview_districts: Vec<&str> = statistics_tables::table_cells(&preview_doc, "district")
        .iter()
        .map(|cell| cell["dimensions"]["district"].as_str().unwrap())
        .collect();
    assert_eq!(preview_districts, vec!["north", "south"]);
    assert_eq!(
        statistics_tables::table_cells(&preview_doc, "district")[0]["value"],
        10
    );
    assert_eq!(statistics_tables::total_cells(&preview_doc)[0]["value"], 10);

    // Correction publish of period 1 also uses the short list for cells, totals,
    // dimension metadata, and its stored header code_lists.
    let v2 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "p1-v2")
        .await;
    assert_eq!(v2.status(), StatusCode::CREATED);
    assert_eq!(body_json(v2).await["version"], 2);
    assert_eq!(
        fixture
            .header_code_lists(PROTECTED_DATASET, "2025-01", 2)
            .await,
        expected_district_code_lists(&["north", "south"])
    );
    let v2_doc = body_json(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases/2025-01/versions/2?accessProfile=reader"
            ))
            .await,
    )
    .await;
    assert_eq!(v2_doc["dimensions"][0]["codes"], json!(["north", "south"]));
    let v2_districts: Vec<&str> = statistics_tables::table_cells(&v2_doc, "district")
        .iter()
        .map(|cell| cell["dimensions"]["district"].as_str().unwrap())
        .collect();
    assert_eq!(v2_districts, vec!["north", "south"]);
    assert_eq!(statistics_tables::total_cells(&v2_doc)[0]["value"], 10);

    // A unit of period 1 carrying the newer code "east" (added after period 1's
    // first release) is refused on correction and dry run with 422
    // `code-outside-period-list`, naming the dimension and never echoing the
    // record value.
    fixture.create_unit("p1-east-0", "east", "2025-01-20").await;
    for response in [
        fixture.dry_run(PROTECTED_DATASET, "2025-01", "final").await,
        fixture
            .publish(PROTECTED_DATASET, "2025-01", "final", "p1-v3-outside")
            .await,
    ] {
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "statistical-dataset.release-refused");
        assert_eq!(problem["refusalCode"], "code-outside-period-list");
        let detail = problem["detail"].as_str().expect("detail string");
        assert!(
            detail.contains("district"),
            "detail must name dimension: {detail}"
        );
        assert!(
            detail.contains("outside the list of the period's first release"),
            "detail must explain the newer code: {detail}"
        );
        assert!(
            detail.contains("A period keeps that list."),
            "detail must state the fixed period list rule: {detail}"
        );
        assert!(
            !problem.to_string().contains("east"),
            "diagnostic must not echo a record value: {problem}"
        );
    }

    // When a period's list equals the active list, a code outside the domain
    // stays a 500 `statistical-dataset.domain-violation`.
    let entity = &fixture.registry.entities()["unit"];
    let table = format!("registry_data.{}", entity.physical_table);
    let district_col = &entity
        .stored_fields
        .iter()
        .find(|field| field.logical.id == "district")
        .expect("district stored field")
        .physical_name;
    let reported_col = &entity
        .stored_fields
        .iter()
        .find(|field| field.logical.id == "reported-on")
        .expect("reported-on stored field")
        .physical_name;
    fixture
        .create_unit("p2-corrupt-0", "north", "2025-02-10")
        .await;
    fixture
        .migration
        .batch_execute(&format!(
            "ALTER TABLE {table} DROP CONSTRAINT unit_district_vocab_chk"
        ))
        .await
        .expect("drop district check constraint");
    let updated = fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE {table} SET \"{district_col}\" = 'unlisted-corrupt'
                  WHERE \"{reported_col}\" = DATE '2025-02-10'"
            ),
            &[],
        )
        .await
        .expect("inject corrupt value");
    assert_eq!(updated, 1);
    for response in [
        fixture.dry_run(PROTECTED_DATASET, "2025-02", "final").await,
        fixture
            .publish(PROTECTED_DATASET, "2025-02", "final", "p2-v1-corrupt")
            .await,
    ] {
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "statistical-dataset.domain-violation");
        assert_eq!(
            problem["fieldPath"],
            format!("statisticalDatasets[id={PROTECTED_DATASET}].dimensions[id=district]")
        );
        assert!(
            !problem.to_string().contains("unlisted-corrupt"),
            "diagnostic must not echo a record value: {problem}"
        );
    }

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withdrawn_first_release_keeps_code_lists_and_fixes_next_release_of_period() {
    let mut fixture = SeriesFixture::start(&["north", "south"], 5).await;
    for index in 0..5 {
        fixture
            .create_unit(&format!("p1-north-{index}"), "north", "2025-01-10")
            .await;
    }
    let v1 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "p1-v1")
        .await;
    assert_eq!(v1.status(), StatusCode::CREATED);

    let withdrawn = fixture
        .withdraw(PROTECTED_DATASET, "2025-01", 1, "p1-w1")
        .await;
    assert_eq!(withdrawn.status(), StatusCode::OK);
    assert_eq!(
        fixture
            .header_code_lists(PROTECTED_DATASET, "2025-01", 1)
            .await,
        expected_district_code_lists(&["north", "south"])
    );
    let content_count: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_statistical_release_contents
              WHERE dataset_id = $1 AND period_code = '2025-01'",
            &[&PROTECTED_DATASET],
        )
        .await
        .expect("content count reads")
        .get(0);
    assert_eq!(content_count, 0);

    // Grow vocabulary, then publish the next release of the same period.
    fixture
        .switch_project(
            registry_source(&["north", "south", "east"], 5),
            &["north", "south", "east"],
            None,
        )
        .await;
    let v2 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "p1-v2")
        .await;
    assert_eq!(v2.status(), StatusCode::CREATED);
    assert_eq!(
        fixture
            .header_code_lists(PROTECTED_DATASET, "2025-01", 2)
            .await,
        expected_district_code_lists(&["north", "south"])
    );
    let v2_doc = body_json(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases/2025-01/versions/2?accessProfile=reader"
            ))
            .await,
    )
    .await;
    assert_eq!(v2_doc["dimensions"][0]["codes"], json!(["north", "south"]));

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_publish_returns_version_conflict_when_fixed_lists_change_before_lock() {
    let mut fixture = SeriesFixture::start(&["north", "south", "east"], 5).await;
    let pause = StatisticsPublishPause::default();
    fixture
        .switch_project(
            registry_source(&["north", "south", "east"], 5),
            &["north", "south", "east"],
            Some(pause.clone()),
        )
        .await;
    let app = fixture.app.clone();
    let in_flight = tokio::spawn(async move {
        send(
            &app,
            Method::POST,
            &format!("/v1/statistics/{PROTECTED_DATASET}/releases/2025-01/versions?accessProfile=publisher"),
            claims("publisher-1", "series:publish"),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "concurrent-code-list"),
            ],
            serde_json::to_vec(&json!({"status": "final"})).unwrap(),
        )
        .await
    });
    pause.wait_until_reached().await;

    // While the in-flight publish is paused after computing on ["north", "south", "east"],
    // insert a version 1 with history_head_position = 0 fixing ["north", "south"].
    let definition_digest =
        &fixture.registry.statistical_datasets()[PROTECTED_DATASET].definition_digest;
    let short_lists = expected_district_code_lists(&["north", "south"]);
    let dummy_digest = format!("sha256:{}", "0".repeat(64));
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_versions
                 (dataset_id, period_code, release_version, release_status,
                  history_head_position, snapshot_reference, computed_at,
                  package_digest, definition_digest, content_digest, code_lists)
             VALUES ($1, '2025-01', 1, 'final', 0, NULL, transaction_timestamp(),
                     $2, $3, $4, $5)",
            &[
                &PROTECTED_DATASET,
                &fixture.identity.package_digest,
                definition_digest,
                &dummy_digest,
                &tokio_postgres::types::Json(&short_lists),
            ],
        )
        .await
        .expect("competing v1 inserts");
    pause.resume();

    let response = in_flight.await.expect("task joins");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let problem = body_json(response).await;
    assert_eq!(problem["code"], "statistical-dataset.version-conflict");

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_code_refuses_publication_and_dry_run_even_when_only_withdrawn_releases_carry_it(
) {
    let initial = ["a1", "a2", "a3", "a4", "a5", "a6", "keep"];
    let mut fixture = SeriesFixture::start(&initial, 5).await;
    for index in 0..5 {
        fixture
            .create_unit(&format!("keep-{index}"), "keep", "2025-01-10")
            .await;
    }
    let v1 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "p1-v1")
        .await;
    assert_eq!(v1.status(), StatusCode::CREATED);

    // Shrink the vocabulary by removing six codes that v1 carried.
    fixture
        .switch_project(registry_source(&["keep"], 5), &["keep"], None)
        .await;
    for response in [
        fixture.dry_run(PROTECTED_DATASET, "2025-02", "final").await,
        fixture
            .publish(PROTECTED_DATASET, "2025-02", "final", "p2-shrunk")
            .await,
    ] {
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "statistical-dataset.release-refused");
        assert_eq!(problem["refusalCode"], "code-removed-from-list");
        let detail = problem["detail"].as_str().expect("detail string");
        assert!(detail.len() <= 256, "detail exceeds 256 chars: {detail}");
        assert!(
            detail.contains("district"),
            "detail should name the dimension: {detail}"
        );
        for code in ["a1", "a2", "a3", "a4", "a5"] {
            assert!(
                detail.contains(code),
                "detail should name missing code {code}: {detail}"
            );
        }
        assert!(
            !detail.contains("a6"),
            "detail must list at most five missing codes: {detail}"
        );
    }

    // Withdraw v1: withdrawn releases still carry code_lists and still block
    // publication and dry run when the active list lacks their codes.
    let withdrawn = fixture
        .withdraw(PROTECTED_DATASET, "2025-01", 1, "p1-w1")
        .await;
    assert_eq!(withdrawn.status(), StatusCode::OK);
    for response in [
        fixture.dry_run(PROTECTED_DATASET, "2025-02", "final").await,
        fixture
            .publish(PROTECTED_DATASET, "2025-02", "final", "p2-shrunk-withdrawn")
            .await,
    ] {
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "statistical-dataset.release-refused");
        assert_eq!(problem["refusalCode"], "code-removed-from-list");
    }

    // Restoring the removed codes (and adding a new one) lets publication pass.
    let restored = ["a1", "a2", "a3", "a4", "a5", "a6", "keep", "added"];
    fixture
        .switch_project(registry_source(&restored, 5), &restored, None)
        .await;
    let p2 = fixture
        .publish(PROTECTED_DATASET, "2025-02", "final", "p2-restored")
        .await;
    assert_eq!(p2.status(), StatusCode::CREATED);

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn protected_dataset_refuses_period_served_by_earlier_series_until_withdrawn() {
    let mut fixture = SeriesFixture::start(&["north", "south"], 5).await;
    for index in 0..5 {
        fixture
            .create_unit(&format!("p1-north-{index}"), "north", "2025-01-10")
            .await;
    }
    let v1 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "provisional", "p1-v1")
        .await;
    assert_eq!(v1.status(), StatusCode::CREATED);
    let old_digest = body_json(v1).await["definitionDigest"]
        .as_str()
        .expect("old digest")
        .to_owned();
    let v2 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "p1-v2")
        .await;
    assert_eq!(v2.status(), StatusCode::CREATED);

    // Changing roundingBase starts a new series with a new definitionDigest.
    fixture
        .switch_project(
            registry_source(&["north", "south"], 10),
            &["north", "south"],
            None,
        )
        .await;
    let new_digest = fixture.registry.statistical_datasets()[PROTECTED_DATASET]
        .definition_digest
        .clone();
    assert_ne!(old_digest, new_digest);

    // Both dry run and publish of 2025-01 are refused while earlier-series
    // releases still have content.
    for response in [
        fixture.dry_run(PROTECTED_DATASET, "2025-01", "final").await,
        fixture
            .publish(PROTECTED_DATASET, "2025-01", "final", "p1-new-blocked-1")
            .await,
    ] {
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "statistical-dataset.release-refused");
        assert_eq!(problem["refusalCode"], "period-served-by-earlier-series");
        let detail = problem["detail"].as_str().expect("detail string");
        assert!(detail.len() <= 256, "detail exceeds 256 chars: {detail}");
        assert!(
            detail.to_ascii_lowercase().contains("withdraw"),
            "detail should tell the owner to withdraw earlier releases first: {detail}"
        );
    }

    // A different period not served by the earlier series publishes normally.
    let other_period = fixture
        .publish(PROTECTED_DATASET, "2025-02", "final", "p2-new-series")
        .await;
    assert_eq!(other_period.status(), StatusCode::CREATED);

    // Withdrawing only v1 still leaves v2 served, so 2025-01 stays refused.
    let w1 = fixture
        .withdraw(PROTECTED_DATASET, "2025-01", 1, "p1-w1")
        .await;
    assert_eq!(w1.status(), StatusCode::OK);
    let still_blocked = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "p1-new-blocked-2")
        .await;
    assert_eq!(still_blocked.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body_json(still_blocked).await["refusalCode"],
        "period-served-by-earlier-series"
    );

    // Once all earlier-series releases of 2025-01 are withdrawn, both dry run
    // and publication succeed under the new series.
    let w2 = fixture
        .withdraw(PROTECTED_DATASET, "2025-01", 2, "p1-w2")
        .await;
    assert_eq!(w2.status(), StatusCode::OK);
    let preview = fixture.dry_run(PROTECTED_DATASET, "2025-01", "final").await;
    assert_eq!(preview.status(), StatusCode::OK);
    let published = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "p1-new-ok")
        .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let header = body_json(published).await;
    assert_eq!(header["version"], 3);
    assert_eq!(header["definitionDigest"], new_digest);

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_public_values_dataset_publishes_period_even_when_earlier_series_serves_it() {
    let mut fixture = SeriesFixture::start(&["north", "south"], 5).await;
    for index in 0..5 {
        fixture
            .create_unit(&format!("p1-north-{index}"), "north", "2025-01-10")
            .await;
    }
    let v1 = fixture
        .publish(EXACT_DATASET, "2025-01", "final", "exact-p1-v1")
        .await;
    assert_eq!(v1.status(), StatusCode::CREATED);
    let old_digest = body_json(v1).await["definitionDigest"]
        .as_str()
        .expect("old digest")
        .to_owned();

    // Start a new series on the exact-public-values dataset by changing its population.
    let mut updated = registry_source(&["north", "south"], 5);
    updated["statisticalDatasets"][EXACT_DATASET]["population"] = json!("district ne null");
    fixture
        .switch_project(updated, &["north", "south"], None)
        .await;
    let new_digest = fixture.registry.statistical_datasets()[EXACT_DATASET]
        .definition_digest
        .clone();
    assert_ne!(old_digest, new_digest);

    // Without withdrawing v1, both dry run and publication succeed.
    let preview = fixture.dry_run(EXACT_DATASET, "2025-01", "final").await;
    assert_eq!(preview.status(), StatusCode::OK);
    let v2 = fixture
        .publish(EXACT_DATASET, "2025-01", "final", "exact-p1-v2")
        .await;
    assert_eq!(v2.status(), StatusCode::CREATED);
    let header = body_json(v2).await;
    assert_eq!(header["version"], 2);
    assert_eq!(header["definitionDigest"], new_digest);

    fixture.finish().await;
}
