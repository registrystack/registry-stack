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
                "population": {"field": "code", "isNull": false},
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
                "population": {"field": "code", "isNull": false},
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
        database.provision_policy_roles(&compiled).await;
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
    updated["statisticalDatasets"][EXACT_DATASET]["population"] =
        json!({"field": "district", "isNull": false});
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_release_definitions_orders_active_first_counts_withdrawals_and_enforces_access() {
    let mut fixture = SeriesFixture::start(&["north", "south"], 5).await;

    // Empty dataset with no stored releases returns an empty definitions list.
    let empty = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases:definitions?accessProfile=reader"
        ))
        .await;
    assert_eq!(empty.status(), StatusCode::OK);
    assert_eq!(
        empty
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(empty.headers().get("repr-digest").is_none());
    assert_eq!(body_json(empty).await, json!({"definitions": []}));

    // Caller without read-releases is refused on the definition list as on the release list.
    for path in [
        format!("/v1/statistics/{PROTECTED_DATASET}/releases:definitions"),
        format!("/v1/statistics/{PROTECTED_DATASET}/releases"),
    ] {
        let refused = send(
            &fixture.app,
            Method::GET,
            &path,
            claims("operator-1", "series:operate"),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
    }

    for index in 0..5 {
        fixture
            .create_unit(&format!("d1-p1-{index}"), "north", "2025-01-10")
            .await;
        fixture
            .create_unit(&format!("d1-p2-{index}"), "south", "2025-02-10")
            .await;
    }

    // Definition 1: publish 2025-01 v1 (provisional), 2025-01 v2 (final), 2025-02 v1 (final).
    let d1_p1_v1 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "provisional", "d1-p1-v1")
        .await;
    assert_eq!(d1_p1_v1.status(), StatusCode::CREATED);
    let d1_digest = body_json(d1_p1_v1).await["definitionDigest"]
        .as_str()
        .expect("d1 digest")
        .to_owned();
    let d1_p1_v2 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "d1-p1-v2")
        .await;
    assert_eq!(d1_p1_v2.status(), StatusCode::CREATED);
    let d1_p2_v1 = fixture
        .publish(PROTECTED_DATASET, "2025-02", "final", "d1-p2-v1")
        .await;
    assert_eq!(d1_p2_v1.status(), StatusCode::CREATED);

    // Definition 2 (different population): publish 2025-03 v1 (final).
    let mut source_d2 = registry_source(&["north", "south"], 5);
    source_d2["statisticalDatasets"][PROTECTED_DATASET]["population"] =
        json!({"field": "district", "equals": "north"});
    fixture
        .switch_project(source_d2, &["north", "south"], None)
        .await;
    let d2_digest = fixture.registry.statistical_datasets()[PROTECTED_DATASET]
        .definition_digest
        .clone();
    assert_ne!(d1_digest, d2_digest);
    let d2_p3_v1 = fixture
        .publish(PROTECTED_DATASET, "2025-03", "final", "d2-p3-v1")
        .await;
    assert_eq!(d2_p3_v1.status(), StatusCode::CREATED);

    // Definition 3 (different population again): no releases yet; active has no releases,
    // so d2 (newer created_at) comes before d1.
    let mut source_d3 = registry_source(&["north", "south"], 5);
    source_d3["statisticalDatasets"][PROTECTED_DATASET]["population"] =
        json!({"field": "district", "equals": "south"});
    fixture
        .switch_project(source_d3, &["north", "south"], None)
        .await;
    let d3_digest = fixture.registry.statistical_datasets()[PROTECTED_DATASET]
        .definition_digest
        .clone();
    assert_ne!(d3_digest, d1_digest);
    assert_ne!(d3_digest, d2_digest);

    // Withdraw 2025-01 v1 under d1; definition list counts it as withdrawn.
    let w = fixture
        .withdraw(PROTECTED_DATASET, "2025-01", 1, "d1-p1-w1")
        .await;
    assert_eq!(w.status(), StatusCode::OK);

    let before_active_release = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases:definitions?accessProfile=reader"
        ))
        .await;
    assert_eq!(before_active_release.status(), StatusCode::OK);
    let body = body_json(before_active_release).await;
    assert_eq!(
        body,
        json!({
            "definitions": [
                {
                    "definitionDigest": d2_digest,
                    "active": false,
                    "firstPeriod": "2025-03",
                    "lastPeriod": "2025-03",
                    "releases": 1,
                    "withdrawn": 0,
                },
                {
                    "definitionDigest": d1_digest,
                    "active": false,
                    "firstPeriod": "2025-01",
                    "lastPeriod": "2025-02",
                    "releases": 3,
                    "withdrawn": 1,
                },
            ]
        })
    );

    // Publish a release under the active definition d3: active definition appears first.
    let d3_p4_v1 = fixture
        .publish(PROTECTED_DATASET, "2025-04", "final", "d3-p4-v1")
        .await;
    assert_eq!(d3_p4_v1.status(), StatusCode::CREATED);

    let with_active = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases:definitions?accessProfile=reader"
        ))
        .await;
    assert_eq!(with_active.status(), StatusCode::OK);
    let with_active_json = body_json(with_active).await;
    assert_eq!(
        with_active_json,
        json!({
            "definitions": [
                {
                    "definitionDigest": d3_digest,
                    "active": true,
                    "firstPeriod": "2025-04",
                    "lastPeriod": "2025-04",
                    "releases": 1,
                    "withdrawn": 0,
                },
                {
                    "definitionDigest": d2_digest,
                    "active": false,
                    "firstPeriod": "2025-03",
                    "lastPeriod": "2025-03",
                    "releases": 1,
                    "withdrawn": 0,
                },
                {
                    "definitionDigest": d1_digest,
                    "active": false,
                    "firstPeriod": "2025-01",
                    "lastPeriod": "2025-02",
                    "releases": 3,
                    "withdrawn": 1,
                },
            ]
        })
    );
    // The definition list never contains cell values, code lists, or content digests.
    let rendered = with_active_json.to_string();
    for forbidden in ["contentDigest", "north", "south", "tables", "cells"] {
        assert!(
            !rendered.contains(forbidden),
            "leaked {forbidden}: {rendered}"
        );
    }

    fixture.finish().await;
}

fn source_with_owner_and_measures(
    districts: &[&str],
    population: Value,
    contributor_field: Option<&str>,
    dimension: &str,
    include_amount_sum: bool,
) -> Value {
    let unit_fields = json!([
        "code",
        "district",
        "region",
        "amount",
        "owner",
        "reported-on"
    ]);
    let contributor = match contributor_field {
        Some(field) => json!({"type": "field", "field": field}),
        None => json!({"type": "each-record"}),
    };
    let exact_measures = if include_amount_sum {
        json!({
            "count": {"type": "count"},
            "total-amount": {"type": "sum", "field": "amount"}
        })
    } else {
        json!({"count": {"type": "count"}})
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
            "districts": {"values": districts},
            "regions": {"values": ["coastal", "inland"]}
        },
        "recordTypes": {
            "person": {
                "primaryDataset": "series",
                "route": "people",
                "mutationMode": "mutable",
                "classification": "public",
                "fields": [
                    {"id": "name", "type": "string", "maximumLength": 64, "required": true, "classification": "public"}
                ]
            },
            "unit": {
                "primaryDataset": "series",
                "route": "units",
                "mutationMode": "mutable",
                "classification": "public",
                "fields": [
                    {"id": "code", "type": "string", "maximumLength": 64, "required": true, "classification": "public"},
                    {"id": "district", "type": "vocabulary-code", "vocabulary": "districts", "required": true, "classification": "public"},
                    {"id": "region", "type": "vocabulary-code", "vocabulary": "regions", "required": true, "classification": "public"},
                    {"id": "amount", "type": "int64", "required": true, "classification": "public"},
                    {"id": "owner", "type": "reference", "target": "person", "required": false, "classification": "public"},
                    {"id": "reported-on", "type": "date", "required": true, "classification": "public"}
                ]
            }
        },
        "accessProfiles": {
            "operator": {
                "principalClaim": "principal",
                "requiredScopes": ["series:operate"],
                "permissions": {
                    "records": [
                        {
                            "recordType": "person",
                            "operations": ["create", "get", "list"],
                            "readableFields": ["name"],
                            "writableFields": ["name"],
                            "filterableFields": ["name"],
                            "allowCount": true,
                            "rowBoundaries": "unrestricted"
                        },
                        {
                            "recordType": "unit",
                            "operations": ["create", "get", "list", "patch"],
                            "readableFields": unit_fields,
                            "writableFields": unit_fields,
                            "filterableFields": unit_fields,
                            "allowCount": true,
                            "rowBoundaries": "unrestricted"
                        }
                    ]
                }
            },
            "publisher": {
                "principalClaim": "principal",
                "requiredScopes": ["series:publish"],
                "permissions": {
                    "records": [{
                        "recordType": "unit",
                        "operations": ["list"],
                        "readableFields": unit_fields,
                        "filterableFields": unit_fields,
                        "allowCount": true,
                        "rowBoundaries": "unrestricted"
                    }],
                    "datasets": [
                        {"dataset": PROTECTED_DATASET, "operations": ["read-live", "read-exact", "publish", "read-releases"]},
                        {"dataset": EXACT_DATASET, "operations": ["read-live", "publish", "read-releases"]}
                    ]
                }
            },
            "reader": {
                "principalClaim": "principal",
                "requiredScopes": ["series:read"],
                "permissions": {
                    "datasets": [
                        {"dataset": PROTECTED_DATASET, "operations": ["read-releases"]},
                        {"dataset": EXACT_DATASET, "operations": ["read-releases"]}
                    ]
                }
            }
        },
        "statisticalDatasets": {
            (PROTECTED_DATASET): {
                "recordType": "unit",
                "population": population,
                "period": {
                    "type": "flow",
                    "field": "reported-on",
                    "granularity": "month",
                    "firstPeriod": "2025-01"
                },
                "dimensions": ["district"],
                "exactReads": {"accessProfile": "publisher"},
                "disclosure": {
                    "type": "minimum-count-and-rounding",
                    "minimumCount": 3,
                    "roundingBase": 5,
                    "contributor": contributor
                }
            },
            (EXACT_DATASET): {
                "recordType": "unit",
                "population": population,
                "period": {
                    "type": "flow",
                    "field": "reported-on",
                    "granularity": "month",
                    "firstPeriod": "2025-01"
                },
                "dimensions": [dimension],
                "measures": exact_measures,
                "disclosure": {"type": "exact-public-values"}
            }
        }
    })
}

async fn start_rich_fixture(source: Value) -> SeriesFixture {
    let compiled = compile_source(&source);
    let database = TestDatabase::create(4).await;
    database.provision_policy_roles(&compiled).await;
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
            label: "package-statistics-series-rich-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    let app = build_router(&database, compiled.clone(), identity.clone(), None);
    SeriesFixture {
        database,
        migration,
        migration_task,
        identity,
        registry: compiled,
        app,
    }
}

async fn create_rich_unit(
    fixture: &SeriesFixture,
    code: &str,
    district: &str,
    region: &str,
    amount: i64,
    reported_on: &str,
) {
    let response = send(
        &fixture.app,
        Method::POST,
        "/v1/records/units?accessProfile=operator",
        claims("operator-1", "series:operate"),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", &format!("create-rich-unit-{code}")),
        ],
        serde_json::to_vec(&json!({
            "data": {
                "code": code,
                "district": district,
                "region": region,
                "amount": amount,
                "reportedOn": reported_on,
            }
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::CREATED,
        "create rich unit {code}: {}",
        body_text(response).await
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reading_earlier_definition_serves_stored_bytes_legacy_flat_upgrades_and_series_from_stored_documents(
) {
    let mut fixture = start_rich_fixture(source_with_owner_and_measures(
        &["north", "south"],
        json!({"field": "code", "isNull": false}),
        None,
        "district",
        true,
    ))
    .await;

    for index in 0..5 {
        create_rich_unit(
            &fixture,
            &format!("p1-n-{index}"),
            "north",
            "coastal",
            10,
            "2025-01-10",
        )
        .await;
    }
    create_rich_unit(&fixture, "p1-s-0", "south", "inland", 5, "2025-01-12").await;

    // Publish 2025-01 v1 (provisional) and v2 (final) under definition D1.
    let d1_p1_v1 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "provisional", "d1-p1-v1")
        .await;
    assert_eq!(d1_p1_v1.status(), StatusCode::CREATED);
    let d1_digest = body_json(d1_p1_v1).await["definitionDigest"]
        .as_str()
        .expect("d1 digest")
        .to_owned();
    let d1_p1_v2 = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "d1-p1-v2")
        .await;
    assert_eq!(d1_p1_v2.status(), StatusCode::CREATED);

    // Grow vocabulary inside D1 (same definitionDigest), publish 2025-02 v1.
    fixture
        .switch_project(
            source_with_owner_and_measures(
                &["north", "south", "east"],
                json!({"field": "code", "isNull": false}),
                None,
                "district",
                true,
            ),
            &["north", "south", "east"],
            None,
        )
        .await;
    assert_eq!(
        fixture.registry.statistical_datasets()[PROTECTED_DATASET].definition_digest,
        d1_digest
    );
    for index in 0..4 {
        create_rich_unit(
            &fixture,
            &format!("p2-e-{index}"),
            "east",
            "coastal",
            20,
            "2025-02-05",
        )
        .await;
    }
    let d1_p2_v1 = fixture
        .publish(PROTECTED_DATASET, "2025-02", "final", "d1-p2-v1")
        .await;
    assert_eq!(d1_p2_v1.status(), StatusCode::CREATED);
    let d1_p2_header = body_json(d1_p2_v1).await;
    let d1_p2_content_digest = d1_p2_header["contentDigest"]
        .as_str()
        .expect("d1 p2 contentDigest")
        .to_owned();

    // Insert a legacy flat-cells stored release for 2025-03 v1 under D1 (no `format`,
    // `dataset.unit`, `_T`, and no `contributor` in `disclosure`).
    let legacy_value = json!({
        "dataset": {
            "id": PROTECTED_DATASET,
            "unit": "unit",
            "measures": [{"id": "count", "type": "count"}],
            "periodKind": "flow",
            "granularity": "month",
            "population": "code ne null",
            "definitionDigest": d1_digest,
        },
        "periods": [{
            "code": "2025-03",
            "start": "2025-03-01",
            "end": "2025-04-01",
            "referenceDate": "2025-03-31",
            "ended": true
        }],
        "dimensions": [
            {"field": "district", "vocabulary": "districts", "codes": ["north", "south", "east", "_T"]}
        ],
        "cells": [
            {"period": "2025-03", "dimensions": {"district": "north"}, "measure": "count", "value": 5, "status": "rounded"},
            {"period": "2025-03", "dimensions": {"district": "south"}, "measure": "count", "value": null, "status": "suppressed"},
            {"period": "2025-03", "dimensions": {"district": "east"}, "measure": "count", "value": 0, "status": "exact"},
            {"period": "2025-03", "dimensions": {"district": "_T"}, "measure": "count", "value": 5, "status": "rounded"}
        ],
        "release": {
            "period": "2025-03",
            "version": 1,
            "status": "final",
            "snapshot": null,
            "computedAt": "2025-04-01T00:00:00Z",
            "packageDigest": fixture.identity.package_digest,
        },
        "disclosure": {
            "method": "minimum-count-and-rounding",
            "minimumCount": 3,
            "roundingBase": 5,
            "roundingRule": "nearest-multiple-halves-up",
            "totals": "rounded-independently"
        }
    });
    let legacy_bytes = registry_platform_canonical_json::canonicalize_json(&legacy_value)
        .expect("legacy flat document canonicalizes");
    let legacy_digest = format!(
        "sha256:{}",
        registry_breg::statistics::sha256_hex(&legacy_bytes)
    );
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_versions
                 (dataset_id, period_code, release_version, release_status,
                  history_head_position, snapshot_reference, computed_at,
                  package_digest, definition_digest, content_digest, code_lists)
             VALUES ($1, '2025-03', 1, 'final', 0, NULL, '2025-04-01T00:00:00Z'::timestamptz,
                     $2, $3, $4, NULL)",
            &[
                &PROTECTED_DATASET,
                &fixture.identity.package_digest,
                &d1_digest,
                &legacy_digest,
            ],
        )
        .await
        .expect("legacy header inserts");
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_contents
                 (dataset_id, period_code, release_version, document)
             VALUES ($1, '2025-03', 1, $2)",
            &[&PROTECTED_DATASET, &legacy_bytes],
        )
        .await
        .expect("legacy content inserts");

    // Also publish a release on EXACT_DATASET so we can prove another dataset's digest
    // is never revealed on PROTECTED_DATASET.
    let other_ds = fixture
        .publish(EXACT_DATASET, "2025-01", "final", "other-ds-p1-v1")
        .await;
    assert_eq!(other_ds.status(), StatusCode::CREATED);
    let other_dataset_digest = body_json(other_ds).await["definitionDigest"]
        .as_str()
        .expect("other dataset digest")
        .to_owned();

    // Switch to successor definition D2: changed population AND contributor field = "owner".
    fixture
        .switch_project(
            source_with_owner_and_measures(
                &["north", "south", "east"],
                json!({"field": "district", "equals": "north"}),
                Some("owner"),
                "region",
                false,
            ),
            &["north", "south", "east"],
            None,
        )
        .await;
    let d2_digest = fixture.registry.statistical_datasets()[PROTECTED_DATASET]
        .definition_digest
        .clone();
    assert_ne!(d1_digest, d2_digest);

    // Publish 2025-04 under active D2, and withdraw 2025-01 v1 under D1.
    for index in 0..5 {
        create_rich_unit(
            &fixture,
            &format!("p4-n-{index}"),
            "north",
            "coastal",
            30,
            "2025-04-10",
        )
        .await;
    }
    let d2_p4_v1 = fixture
        .publish(PROTECTED_DATASET, "2025-04", "final", "d2-p4-v1")
        .await;
    assert_eq!(d2_p4_v1.status(), StatusCode::CREATED);
    let w_d1 = fixture
        .withdraw(PROTECTED_DATASET, "2025-01", 1, "w-d1-p1-v1")
        .await;
    assert_eq!(w_d1.status(), StatusCode::OK);

    // 1. Definition list shows active D2 first, then D1 with exact counts (4 releases, 1 withdrawn).
    let defs = body_json(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases:definitions?accessProfile=reader"
            ))
            .await,
    )
    .await;
    assert_eq!(
        defs,
        json!({
            "definitions": [
                {
                    "definitionDigest": d2_digest,
                    "active": true,
                    "firstPeriod": "2025-04",
                    "lastPeriod": "2025-04",
                    "releases": 1,
                    "withdrawn": 0,
                },
                {
                    "definitionDigest": d1_digest,
                    "active": false,
                    "firstPeriod": "2025-01",
                    "lastPeriod": "2025-03",
                    "releases": 4,
                    "withdrawn": 1,
                }
            ]
        })
    );

    // 2. Without definitionDigest, release list, release reads and series read serve active D2 only.
    let active_list = body_json(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases?accessProfile=reader"
            ))
            .await,
    )
    .await;
    assert_eq!(active_list["items"].as_array().unwrap().len(), 1);
    assert_eq!(active_list["items"][0]["period"], "2025-04");
    assert_eq!(active_list["items"][0]["definitionDigest"], d2_digest);
    assert_eq!(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases/2025-02?accessProfile=reader"
            ))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases/2025-02/versions/1?accessProfile=reader"
            ))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let active_series = body_json(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases:series?accessProfile=reader&from=2025-01&to=2025-04"
            ))
            .await,
    )
    .await;
    assert_eq!(active_series["dataset"]["definitionDigest"], d2_digest);
    assert!(active_series["periods"][0].get("version").is_none());
    assert!(active_series["periods"][1].get("version").is_none());
    assert!(active_series["periods"][2].get("version").is_none());
    assert_eq!(active_series["periods"][3]["version"]["version"], 1);

    // 3. With definitionDigest=D1, release list serves D1 releases with pagination bound to D1.
    let d1_page1 = body_json(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases?accessProfile=reader&definitionDigest={d1_digest}&limit=2"
            ))
            .await,
    )
    .await;
    assert_eq!(d1_page1["items"].as_array().unwrap().len(), 2);
    assert_eq!(d1_page1["items"][0]["period"], "2025-03");
    assert_eq!(d1_page1["items"][1]["period"], "2025-02");
    assert_eq!(d1_page1["pageInfo"]["hasMore"], true);
    let cursor = d1_page1["pageInfo"]["nextCursor"].as_str().unwrap();

    // Cursor bound to D1 is rejected on active definition.
    let wrong_cursor = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases?accessProfile=reader&limit=2&cursor={cursor}"
        ))
        .await;
    assert_eq!(wrong_cursor.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(wrong_cursor).await["code"],
        "query.cursor-invalid"
    );

    // Cursor works on page 2 of D1 and includes the withdrawn release without contentDigest.
    let d1_page2 = body_json(
        fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases?accessProfile=reader&definitionDigest={d1_digest}&limit=2&cursor={cursor}"
            ))
            .await,
    )
    .await;
    assert_eq!(d1_page2["items"].as_array().unwrap().len(), 2);
    assert_eq!(d1_page2["items"][0]["period"], "2025-01");
    assert_eq!(d1_page2["items"][0]["version"], 2);
    assert_eq!(d1_page2["items"][1]["period"], "2025-01");
    assert_eq!(d1_page2["items"][1]["version"], 1);
    assert!(d1_page2["items"][1].get("contentDigest").is_none());
    assert_eq!(
        d1_page2["items"][1]["withdrawal"]["reason"],
        "source-data-error"
    );
    assert_eq!(d1_page2["pageInfo"]["hasMore"], false);

    // 4. Latest and version reads with definitionDigest=D1 return byte-for-byte what was stored.
    for uri in [
        format!("/v1/statistics/{PROTECTED_DATASET}/releases/2025-02?accessProfile=reader&definitionDigest={d1_digest}"),
        format!("/v1/statistics/{PROTECTED_DATASET}/releases/2025-02/versions/1?accessProfile=reader&definitionDigest={d1_digest}"),
    ] {
        let resp = fixture.get(&uri).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let actual_digest = format!("sha256:{}", registry_breg::statistics::sha256_hex(&bytes));
        assert_eq!(actual_digest, d1_p2_content_digest, "byte-for-byte match for {uri}");
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(doc["dataset"]["definitionDigest"], d1_digest);
        assert_eq!(doc["dataset"]["population"], r#"{"field":"code","isNull":false}"#);
        assert_eq!(doc["disclosure"]["contributor"], json!({"type": "each-record"}));
    }

    // 5. Withdrawn release of earlier definition answers 410 statistical-dataset.version-withdrawn.
    let withdrawn_resp = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases/2025-01/versions/1?accessProfile=reader&definitionDigest={d1_digest}"
        ))
        .await;
    assert_eq!(withdrawn_resp.status(), StatusCode::GONE);
    let withdrawn_problem = body_json(withdrawn_resp).await;
    assert_eq!(
        withdrawn_problem["code"],
        "statistical-dataset.version-withdrawn"
    );
    assert_eq!(withdrawn_problem["reasonCode"], "source-data-error");

    // 6. Legacy flat stored release under D1 is served as v2 tables stating each-record,
    // even though active D2 declares contributor: field(owner).
    let legacy_resp = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases/2025-03/versions/1?accessProfile=reader&definitionDigest={d1_digest}"
        ))
        .await;
    assert_eq!(legacy_resp.status(), StatusCode::OK);
    let legacy_doc = body_json(legacy_resp).await;
    assert_eq!(
        legacy_doc["format"],
        "id.registrystack.org/formats/breg/statistics/v2"
    );
    assert_eq!(legacy_doc["dataset"]["unitType"], "unit");
    assert!(legacy_doc["dataset"].get("unit").is_none());
    assert_eq!(
        statistics_tables::table_ids(&legacy_doc),
        vec!["district", "_total"]
    );
    assert_eq!(
        legacy_doc["disclosure"]["contributor"],
        json!({"type": "each-record"})
    );

    // 7. Series read of D1 is built purely from stored documents: dataset & disclosure come
    // from D1 (not active D2), dimensions come from the latest period read (2025-02 with east).
    let d1_series_resp = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases:series?accessProfile=reader&from=2025-01&to=2025-02&definitionDigest={d1_digest}"
        ))
        .await;
    assert_eq!(d1_series_resp.status(), StatusCode::OK);
    let d1_series = body_json(d1_series_resp).await;
    assert_eq!(d1_series["dataset"]["definitionDigest"], d1_digest);
    assert_eq!(
        d1_series["dataset"]["population"],
        r#"{"field":"code","isNull":false}"#
    );
    assert_eq!(
        d1_series["disclosure"]["contributor"],
        json!({"type": "each-record"})
    );
    assert_eq!(
        d1_series["dimensions"],
        json!([{"field": "district", "vocabulary": "districts", "codes": ["north", "south", "east"]}])
    );
    assert_eq!(d1_series["periods"][0]["code"], "2025-01");
    assert_eq!(d1_series["periods"][0]["version"]["version"], 2);
    assert_eq!(d1_series["periods"][1]["code"], "2025-02");
    assert_eq!(d1_series["periods"][1]["version"]["version"], 1);

    // 8. Unknown digest and a digest from another dataset answer as missing releases.
    let unknown_digest = format!("sha256:{}", "0".repeat(64));
    for missing_digest in [&unknown_digest, &other_dataset_digest] {
        let missing_list = body_json(
            fixture
                .get(&format!(
                    "/v1/statistics/{PROTECTED_DATASET}/releases?accessProfile=reader&definitionDigest={missing_digest}"
                ))
                .await,
        )
        .await;
        assert_eq!(missing_list["items"], json!([]));
        for uri in [
            format!("/v1/statistics/{PROTECTED_DATASET}/releases/2025-01?accessProfile=reader&definitionDigest={missing_digest}"),
            format!("/v1/statistics/{PROTECTED_DATASET}/releases/2025-01/versions/1?accessProfile=reader&definitionDigest={missing_digest}"),
            format!("/v1/statistics/{PROTECTED_DATASET}/releases:series?accessProfile=reader&from=2025-01&to=2025-02&definitionDigest={missing_digest}"),
        ] {
            let missing = fixture.get(&uri).await;
            assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{uri}");
            assert_eq!(body_json(missing).await["code"], "resource.not-found");
        }
    }

    // 9. Malformed definitionDigest answers 400 query.invalid naming definitionDigest.
    for bad in [
        "not-a-digest",
        "sha256:short",
        &format!("sha256:{}", "A".repeat(64)),
    ] {
        let resp = fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases?accessProfile=reader&definitionDigest={bad}"
            ))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad}");
        let problem = body_json(resp).await;
        assert_eq!(problem["code"], "query.invalid");
        assert_eq!(problem["fieldPath"], "definitionDigest");
    }

    // 10. Live and exact reads take no definitionDigest.
    for uri in [
        format!("/v1/statistics/{PROTECTED_DATASET}:live?accessProfile=publisher&definitionDigest={d1_digest}"),
        format!("/v1/statistics/{PROTECTED_DATASET}:exact?accessProfile=publisher&from=2025-01&to=2025-01&definitionDigest={d1_digest}"),
    ] {
        let resp = send(
            &fixture.app,
            Method::GET,
            &uri,
            claims("publisher-1", "series:publish"),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        let problem = body_json(resp).await;
        assert_eq!(problem["code"], "query.invalid");
        assert_eq!(problem["fieldPath"], "definitionDigest");
    }

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn earlier_definition_selection_and_batch_read_validate_against_stored_document() {
    // Definition D1 on EXACT_DATASET: dimension=district, measures=[count, total-amount].
    let mut fixture = start_rich_fixture(source_with_owner_and_measures(
        &["north", "south"],
        json!({"field": "code", "isNull": false}),
        None,
        "district",
        true,
    ))
    .await;

    for index in 0..3 {
        create_rich_unit(
            &fixture,
            &format!("m1-n-{index}"),
            "north",
            "coastal",
            100,
            "2025-01-10",
        )
        .await;
    }
    create_rich_unit(&fixture, "m1-s-0", "south", "inland", 50, "2025-01-12").await;

    let d1_pub = fixture
        .publish(EXACT_DATASET, "2025-01", "final", "exact-d1-p1")
        .await;
    assert_eq!(d1_pub.status(), StatusCode::CREATED);
    let d1_digest = body_json(d1_pub).await["definitionDigest"]
        .as_str()
        .expect("d1 digest")
        .to_owned();

    // Switch to active definition D2 on EXACT_DATASET: dimension=region, measures=[count] only.
    fixture
        .switch_project(
            source_with_owner_and_measures(
                &["north", "south"],
                json!({"field": "code", "isNull": false}),
                None,
                "region",
                false,
            ),
            &["north", "south"],
            None,
        )
        .await;
    let d2_digest = fixture.registry.statistical_datasets()[EXACT_DATASET]
        .definition_digest
        .clone();
    assert_ne!(d1_digest, d2_digest);

    create_rich_unit(&fixture, "m2-c-0", "north", "coastal", 75, "2025-02-10").await;
    let d2_pub = fixture
        .publish(EXACT_DATASET, "2025-02", "final", "exact-d2-p2")
        .await;
    assert_eq!(d2_pub.status(), StatusCode::CREATED);

    // Selection on D1 naming measure `total-amount` (removed in D2) and table/dimension `district` (removed in D2) is served.
    for uri in [
        format!("/v1/statistics/{EXACT_DATASET}/releases/2025-01?accessProfile=reader&definitionDigest={d1_digest}&table=district&measure=total-amount&dimension.district=north"),
        format!("/v1/statistics/{EXACT_DATASET}/releases/2025-01/versions/1?accessProfile=reader&definitionDigest={d1_digest}&table=district&measure=total-amount&dimension.district=north"),
        format!("/v1/statistics/{EXACT_DATASET}/releases:series?accessProfile=reader&from=2025-01&to=2025-01&definitionDigest={d1_digest}&table=district&measure=total-amount&dimension.district=north"),
    ] {
        let resp = fixture.get(&uri).await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let doc = body_json(resp).await;
        assert_eq!(doc["dataset"]["definitionDigest"], d1_digest);
        assert_eq!(
            doc["selection"],
            json!({
                "table": "district",
                "measure": ["total-amount"],
                "dimension": {"district": ["north"]},
            })
        );
        let cells = statistics_tables::table_cells(&doc, "district");
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0]["measure"], "total-amount");
        assert_eq!(cells[0]["dimensions"], json!({"district": "north"}));
        assert_eq!(cells[0]["value"], "300");
    }

    // CSV on D1 with its own table works, and without table is refused.
    let csv_ok = send(
        &fixture.app,
        Method::GET,
        &format!("/v1/statistics/{EXACT_DATASET}/releases/2025-01?accessProfile=reader&definitionDigest={d1_digest}&table=district&measure=total-amount"),
        claims("reader-1", "series:read"),
        &[("accept", "text/csv")],
        Vec::new(),
    )
    .await;
    assert_eq!(csv_ok.status(), StatusCode::OK);
    let csv_body = body_text(csv_ok).await;
    assert!(csv_body.starts_with("period,periodStart,periodEnd,district,measure,value,status\r\n"));
    assert!(csv_body.contains("2025-01,2025-01-01,2025-02-01,north,total-amount,300,exact"));

    let csv_no_table = send(
        &fixture.app,
        Method::GET,
        &format!("/v1/statistics/{EXACT_DATASET}/releases/2025-01?accessProfile=reader&definitionDigest={d1_digest}"),
        claims("reader-1", "series:read"),
        &[("accept", "text/csv")],
        Vec::new(),
    )
    .await;
    assert_eq!(csv_no_table.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(csv_no_table).await["fieldPath"], "table");

    // Measure neither definition has is refused with 400 query.invalid naming measure.
    let bad_measure = fixture
        .get(&format!(
            "/v1/statistics/{EXACT_DATASET}/releases/2025-01?accessProfile=reader&definitionDigest={d1_digest}&measure=no-such-measure"
        ))
        .await;
    assert_eq!(bad_measure.status(), StatusCode::BAD_REQUEST);
    let bad_measure_json = body_json(bad_measure).await;
    assert_eq!(bad_measure_json["code"], "query.invalid");
    assert_eq!(bad_measure_json["fieldPath"], "measure");

    // Table from active D2 (`region`) that D1 does not have returns 404 statistics.table-not-published.
    let bad_table = fixture
        .get(&format!(
            "/v1/statistics/{EXACT_DATASET}/releases/2025-01?accessProfile=reader&definitionDigest={d1_digest}&table=region"
        ))
        .await;
    assert_eq!(bad_table.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_json(bad_table).await["code"],
        "statistics.table-not-published"
    );

    // Selected-code limit (>32) still applies on earlier definitions.
    let too_many = vec!["total-amount"; 33].join(",");
    let limit_resp = fixture
        .get(&format!(
            "/v1/statistics/{EXACT_DATASET}/releases/2025-01?accessProfile=reader&definitionDigest={d1_digest}&measure={too_many}"
        ))
        .await;
    assert_eq!(limit_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(limit_resp).await["fieldPath"], "measure");

    // Batch read mixes one item on active D2 and one on earlier D1 (selecting D1's measure/table).
    let batch_resp = send(
        &fixture.app,
        Method::POST,
        "/v1/statistics:batch-read",
        claims("reader-1", "series:read"),
        &[("content-type", "application/json")],
        serde_json::to_vec(&json!({
            "reads": [
                {
                    "dataset": EXACT_DATASET,
                    "operation": "read-latest-release",
                    "accessProfile": "reader",
                    "period": "2025-02",
                    "table": "region",
                    "dimension": {"region": ["coastal"]}
                },
                {
                    "dataset": EXACT_DATASET,
                    "operation": "read-latest-release",
                    "accessProfile": "reader",
                    "definitionDigest": d1_digest,
                    "period": "2025-01",
                    "table": "district",
                    "measure": ["total-amount"],
                    "dimension": {"district": ["north"]}
                },
                {
                    "dataset": EXACT_DATASET,
                    "operation": "read-released-series",
                    "accessProfile": "reader",
                    "definitionDigest": d1_digest,
                    "from": "2025-01",
                    "to": "2025-01",
                    "table": "_total",
                    "measure": ["total-amount"]
                }
            ]
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(batch_resp.status(), StatusCode::OK);
    let batch = body_json(batch_resp).await;
    let results = batch["results"].as_array().expect("batch results");
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["status"], 200);
    assert_eq!(
        results[0]["document"]["dataset"]["definitionDigest"],
        d2_digest
    );
    assert_eq!(
        statistics_tables::table_cells(&results[0]["document"], "region")[0]["value"],
        1
    );
    assert_eq!(results[1]["status"], 200);
    assert_eq!(
        results[1]["document"]["dataset"]["definitionDigest"],
        d1_digest
    );
    assert_eq!(
        statistics_tables::table_cells(&results[1]["document"], "district")[0]["value"],
        "300"
    );
    assert_eq!(results[2]["status"], 200);
    assert_eq!(
        results[2]["document"]["dataset"]["definitionDigest"],
        d1_digest
    );
    assert_eq!(
        statistics_tables::total_cells(&results[2]["document"])[0]["value"],
        "350"
    );

    // A batch predicts no cells for an earlier definition, so the cell cap
    // counts what its items return. A stored release of 1,202 cells answers
    // eight times in one batch and not nine times.
    let stored: Vec<u8> = fixture
        .database
        .admin
        .query_one(
            "SELECT document FROM registry_internal.registry_statistical_release_contents
              WHERE dataset_id = $1 AND period_code = '2025-01' AND release_version = 1",
            &[&EXACT_DATASET],
        )
        .await
        .expect("stored release reads")
        .get(0);
    let mut large: Value = serde_json::from_slice(&stored).expect("stored release parses");
    let codes = (0..600).map(|n| format!("d{n}")).collect::<Vec<_>>();
    large["release"]["version"] = json!(2);
    large["dimensions"][0]["codes"] = json!(codes);
    large["tables"][0]["cells"] = codes
        .iter()
        .flat_map(|code| {
            [("count", json!(1)), ("total-amount", json!("1"))].map(|(measure, value)| {
                json!({
                    "period": "2025-01",
                    "dimensions": {"district": code},
                    "measure": measure,
                    "value": value,
                    "status": "exact",
                })
            })
        })
        .collect();
    let large = registry_platform_canonical_json::canonicalize_json(&large)
        .expect("large release canonicalizes");
    let large_digest = format!("sha256:{}", registry_breg::statistics::sha256_hex(&large));
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_versions
                 (dataset_id, period_code, release_version, release_status,
                  history_head_position, snapshot_reference, computed_at,
                  package_digest, definition_digest, content_digest, code_lists)
             SELECT dataset_id, period_code, 2, release_status,
                    history_head_position, snapshot_reference, computed_at,
                    package_digest, definition_digest, $2, NULL
               FROM registry_internal.registry_statistical_release_versions
              WHERE dataset_id = $1 AND period_code = '2025-01' AND release_version = 1",
            &[&EXACT_DATASET, &large_digest],
        )
        .await
        .expect("large header inserts");
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_contents
                 (dataset_id, period_code, release_version, document)
             VALUES ($1, '2025-01', 2, $2)",
            &[&EXACT_DATASET, &large],
        )
        .await
        .expect("large content inserts");
    for (items, expected) in [(8, StatusCode::OK), (9, StatusCode::BAD_REQUEST)] {
        let reads = vec![
            json!({
                "dataset": EXACT_DATASET,
                "operation": "read-release-version",
                "accessProfile": "reader",
                "definitionDigest": d1_digest,
                "period": "2025-01",
                "version": 2
            });
            items
        ];
        let response = send(
            &fixture.app,
            Method::POST,
            "/v1/statistics:batch-read",
            claims("reader-1", "series:read"),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({ "reads": reads })).unwrap(),
        )
        .await;
        assert_eq!(response.status(), expected, "{items} items");
        let body = body_json(response).await;
        if expected == StatusCode::OK {
            let results = body["results"].as_array().expect("batch results");
            assert_eq!(results.len(), items);
            for result in results {
                assert_eq!(result["status"], 200);
                assert_eq!(
                    statistics_tables::table_cells(&result["document"], "district").len(),
                    1_200
                );
            }
        } else {
            assert_eq!(body["code"], "query.invalid");
        }
    }

    // Batch read rejects definitionDigest on read-live and read-exact.
    for op in ["read-live", "read-exact"] {
        let bad_batch = send(
            &fixture.app,
            Method::POST,
            "/v1/statistics:batch-read",
            claims("publisher-1", "series:publish"),
            &[("content-type", "application/json")],
            serde_json::to_vec(&json!({
                "reads": [{
                    "dataset": PROTECTED_DATASET,
                    "operation": op,
                    "accessProfile": "publisher",
                    "definitionDigest": d1_digest,
                    "from": "2025-01",
                    "to": "2025-01"
                }]
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(bad_batch.status(), StatusCode::BAD_REQUEST, "{op}");
        assert_eq!(body_json(bad_batch).await["code"], "request.invalid");
    }

    fixture.finish().await;
}

/// A series read of an earlier definition cannot size its work from the active
/// dataset. It loads stored documents up to the document byte limit and
/// refuses a longer range, instead of loading every release in the range.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn earlier_definition_series_refuses_a_range_above_the_document_byte_limit() {
    let fixture = SeriesFixture::start(&["north", "south"], 5).await;
    let earlier_digest = format!("sha256:{}", "3".repeat(64));
    for period in ["2025-01", "2025-02", "2025-03"] {
        fixture
            .database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_statistical_release_versions
                     (dataset_id, period_code, release_version, release_status,
                      history_head_position, snapshot_reference, computed_at,
                      package_digest, definition_digest, content_digest, code_lists)
                 VALUES ($1, $2, 1, 'final', 0, NULL, '2025-04-01T00:00:00Z'::timestamptz,
                         $3, $4, $4, NULL)",
                &[
                    &PROTECTED_DATASET,
                    &period,
                    &fixture.identity.package_digest,
                    &earlier_digest,
                ],
            )
            .await
            .expect("header inserts");
        // Three documents of 3 MiB are 9 MiB, above the 8 MiB limit. The
        // refusal comes before any of them is decoded.
        fixture
            .database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_statistical_release_contents
                     (dataset_id, period_code, release_version, document)
                 VALUES ($1, $2, 1, convert_to(repeat('x', 3 * 1024 * 1024), 'UTF8'))",
                &[&PROTECTED_DATASET, &period],
            )
            .await
            .expect("content inserts");
    }

    let response = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases:series?accessProfile=reader&from=2025-01&to=2025-03&definitionDigest={earlier_digest}"
        ))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let problem = body_json(response).await;
    assert_eq!(problem["code"], "query.invalid");
    // As for a range of the active definition that is too large, the answer
    // names no single parameter.
    assert!(problem.get("fieldPath").is_none());

    fixture.finish().await;
}

/// A minimum count below 3 lets a suppressed cell identify one unit, which is
/// why no dataset can declare it any more. A release stored under such a
/// definition stays unserved when a reader names that definition. Its
/// publisher can still see that it exists and withdraw it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn earlier_definition_release_below_the_minimum_count_floor_is_not_served() {
    let fixture = SeriesFixture::start(&["north", "south"], 5).await;
    let published = fixture
        .publish(PROTECTED_DATASET, "2025-01", "final", "floor-p1-v1")
        .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let stored = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases/2025-01/versions/1?accessProfile=reader"
        ))
        .await;
    assert_eq!(stored.status(), StatusCode::OK);
    let mut document = body_json(stored).await;
    let earlier_digest = format!("sha256:{}", "4".repeat(64));
    document["dataset"]["definitionDigest"] = json!(earlier_digest);
    document["disclosure"]["minimumCount"] = json!(2);
    document["release"]["version"] = json!(2);
    let bytes = registry_platform_canonical_json::canonicalize_json(&document)
        .expect("document canonicalizes");
    let content_digest = format!("sha256:{}", registry_breg::statistics::sha256_hex(&bytes));
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_versions
                 (dataset_id, period_code, release_version, release_status,
                  history_head_position, snapshot_reference, computed_at,
                  package_digest, definition_digest, content_digest, code_lists)
             VALUES ($1, '2025-01', 2, 'final', 0, NULL, '2025-02-01T00:00:00Z'::timestamptz,
                     $2, $3, $4, NULL)",
            &[
                &PROTECTED_DATASET,
                &fixture.identity.package_digest,
                &earlier_digest,
                &content_digest,
            ],
        )
        .await
        .expect("header inserts");
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_contents
                 (dataset_id, period_code, release_version, document)
             VALUES ($1, '2025-01', 2, $2)",
            &[&PROTECTED_DATASET, &bytes],
        )
        .await
        .expect("content inserts");

    for suffix in [
        "/2025-01",
        "/2025-01/versions/2",
        ":series?from=2025-01&to=2025-01",
    ] {
        let separator = if suffix.contains('?') { "&" } else { "?" };
        let response = fixture
            .get(&format!(
                "/v1/statistics/{PROTECTED_DATASET}/releases{suffix}{separator}accessProfile=reader&definitionDigest={earlier_digest}"
            ))
            .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{suffix}");
        assert_eq!(body_json(response).await["code"], "resource.not-found");
    }

    let definitions = fixture
        .get(&format!(
            "/v1/statistics/{PROTECTED_DATASET}/releases:definitions?accessProfile=reader"
        ))
        .await;
    assert_eq!(definitions.status(), StatusCode::OK);
    let definitions = body_json(definitions).await;
    assert!(definitions["definitions"]
        .as_array()
        .expect("definitions")
        .iter()
        .any(|definition| definition["definitionDigest"] == earlier_digest.as_str()));

    let withdrawn = fixture
        .withdraw(PROTECTED_DATASET, "2025-01", 2, "floor-withdrawal")
        .await;
    assert_eq!(withdrawn.status(), StatusCode::OK);

    fixture.finish().await;
}

/// One administrative list of 300 areas through four months of change. An area
/// is created, one is renamed, one is split, two are merged, and a unit moves.
/// The list only grows, so the dataset stays one series: each release keeps the
/// list it was published with, and a retired area shows as zero afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_administrative_list_of_hundreds_of_codes_stays_one_series_through_reorganization() {
    let area = |index: usize| format!("area-{index:03}");
    let areas = |count: usize| (0..count).map(area).collect::<Vec<_>>();
    let source = |count: usize, label: &str| {
        let codes = areas(count);
        let codes = codes.iter().map(String::as_str).collect::<Vec<_>>();
        let mut source = registry_source(&codes, 5);
        source["manifestProjection"] = json!({
            "accessProfile": "publisher",
            "classificationCeiling": "public",
            "catalog": {
                "baseUrl": "https://statistics-series.example.test",
                "title": "Units",
                "publisher": {"id": "statistics-office", "name": "Statistics office"}
            },
            "authorities": [{"id": "statistics-office", "name": "Statistics office"}],
            "publicServices": [{"id": "unit-service", "title": "Units", "competentAuthority": "statistics-office"}],
            "datasets": [{"id": "series", "title": "Units", "owner": "Statistics office", "status": "active"}],
            "dataServices": [{"id": "unit-data-service", "title": "Units", "endpointUrl": "https://statistics-series.example.test", "servesDatasets": ["series"]}],
            "vocabularies": [{
                "id": "districts",
                "schemeIri": "https://statistics-series.example.test/districts",
                "concepts": [{"code": "area-001", "label": label}]
            }]
        });
        source
    };
    let mut fixture = SeriesFixture::start(&["area-000"], 5).await;
    let codes = areas(300);
    let codes = codes.iter().map(String::as_str).collect::<Vec<_>>();
    fixture
        .switch_project(source(300, "Old Town"), &codes, None)
        .await;
    let digest = fixture.registry.statistical_datasets()[EXACT_DATASET]
        .definition_digest
        .clone();
    for (code, index) in [
        ("jan-renamed", 1),
        ("jan-merged-a", 2),
        ("jan-merged-b", 3),
        ("jan-split-a", 4),
        ("jan-split-b", 4),
    ] {
        fixture.create_unit(code, &area(index), "2025-01-10").await;
    }
    let moved = send(
        &fixture.app,
        Method::POST,
        "/v1/records/units?accessProfile=operator",
        claims("operator-1", "series:operate"),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", "create-unit-jan-moved"),
        ],
        serde_json::to_vec(&json!({"data": {
            "code": "jan-moved", "district": area(5), "reportedOn": "2025-01-10"
        }}))
        .unwrap(),
    )
    .await;
    assert_eq!(moved.status(), StatusCode::CREATED);
    let moved_etag = moved.headers()["etag"].to_str().unwrap().to_owned();
    let moved_id = body_json(moved).await["data"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();

    // The list grows month by month. February creates area 300 and renames area
    // 1. March splits area 4 into 301 and 302. April merges 2 and 3 into 303.
    for (period, count, label, units) in [
        ("2025-01", 300, "Old Town", vec![]),
        ("2025-02", 301, "New Town", vec![300, 1]),
        ("2025-03", 303, "New Town", vec![301, 302]),
        ("2025-04", 304, "New Town", vec![303]),
    ] {
        let codes = areas(count);
        let codes = codes.iter().map(String::as_str).collect::<Vec<_>>();
        fixture
            .switch_project(source(count, label), &codes, None)
            .await;
        for index in units {
            fixture
                .create_unit(
                    &format!("{period}-{index}"),
                    &area(index),
                    &format!("{period}-10"),
                )
                .await;
        }
        let release = fixture
            .publish(EXACT_DATASET, period, "final", &format!("{period}-v1"))
            .await;
        assert_eq!(release.status(), StatusCode::CREATED, "{period}");
        assert_eq!(body_json(release).await["definitionDigest"], digest);

        // The renamed area keeps its code, and its current label is what a
        // release reader sees.
        let metadata = body_json(fixture.get("/v1/registry?accessProfile=reader").await).await;
        let dataset = metadata["statisticalDatasets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|dataset| dataset["id"] == EXACT_DATASET)
            .unwrap();
        assert_eq!(
            dataset["dimensions"][0]["codeLabels"]["area-001"], label,
            "{period}"
        );
    }

    // A unit moved between areas after the January release. The correction
    // counts it in its area of today, on the list January was published with.
    let patched = send(
        &fixture.app,
        Method::PATCH,
        &format!("/v1/records/units/{moved_id}?accessProfile=operator"),
        claims("operator-1", "series:operate"),
        &[
            ("content-type", "application/json-patch+json"),
            ("idempotency-key", "move-unit"),
            ("if-match", &moved_etag),
        ],
        serde_json::to_vec(&json!([
            {"op": "replace", "path": "/data/district", "value": area(6)}
        ]))
        .unwrap(),
    )
    .await;
    assert_eq!(
        patched.status(),
        StatusCode::OK,
        "{}",
        body_text(patched).await
    );
    let correction = fixture
        .publish(EXACT_DATASET, "2025-01", "final", "2025-01-v2")
        .await;
    assert_eq!(correction.status(), StatusCode::CREATED);
    assert_eq!(body_json(correction).await["version"], 2);

    // One read across every change. Each period has the cells of its own list.
    let series = fixture
        .get(&format!(
            "/v1/statistics/{EXACT_DATASET}/releases:series?accessProfile=reader&from=2025-01&to=2025-04"
        ))
        .await;
    assert_eq!(series.status(), StatusCode::OK);
    let series = body_json(series).await;
    assert_eq!(series["dataset"]["definitionDigest"], digest);
    for (period, count, total, occupied) in [
        (
            "2025-01",
            300,
            6,
            BTreeMap::from([(1, 1), (2, 1), (3, 1), (4, 2), (6, 1)]),
        ),
        ("2025-02", 301, 2, BTreeMap::from([(1, 1), (300, 1)])),
        ("2025-03", 303, 2, BTreeMap::from([(301, 1), (302, 1)])),
        ("2025-04", 304, 1, BTreeMap::from([(303, 1)])),
    ] {
        let cells = statistics_tables::table_cells(&series, "district")
            .iter()
            .filter(|cell| cell["period"] == period)
            .map(|cell| {
                (
                    cell["dimensions"]["district"].as_str().unwrap().to_owned(),
                    cell["value"].as_u64().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let expected = (0..count)
            .map(|index| (area(index), occupied.get(&index).copied().unwrap_or(0)))
            .collect::<Vec<_>>();
        assert_eq!(cells, expected, "{period}");
        assert_eq!(
            statistics_tables::cell_in_table(&series, "_total", period, &[], "count")["value"],
            total
        );
    }

    // Withdrawing the first release leaves its correction served.
    let withdrawal = fixture
        .withdraw(EXACT_DATASET, "2025-01", 1, "2025-01-withdraw")
        .await;
    assert_eq!(withdrawal.status(), StatusCode::OK);
    let first = fixture
        .get(&format!(
            "/v1/statistics/{EXACT_DATASET}/releases/2025-01/versions/1?accessProfile=reader"
        ))
        .await;
    assert_eq!(first.status(), StatusCode::GONE);
    let latest = fixture
        .get(&format!(
            "/v1/statistics/{EXACT_DATASET}/releases/2025-01?accessProfile=reader"
        ))
        .await;
    assert_eq!(latest.status(), StatusCode::OK);
    let latest = body_json(latest).await;
    assert_eq!(
        latest["dimensions"][0]["codes"].as_array().unwrap().len(),
        300
    );

    fixture.finish().await;
}
