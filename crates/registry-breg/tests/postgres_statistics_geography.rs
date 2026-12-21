// SPDX-License-Identifier: Apache-2.0
//! Statistical releases over effective-dated geography (derived vocabulary-code
//! evaluated at each period's reference date) versus a mutable stored field.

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
use registry_breg::compiler::{compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_json, ModuleAssetSource};
use registry_breg::cursor::CursorCodec;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresStatisticsService,
    RegistryLockKey, RegistryStateTestIdentity,
};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use tower::Service as _;
use zeroize::Zeroizing;

const PACKAGE_ID: &str = "statistics-geography-registry";
const DATABASE_ID: &str = "statistics-geography-database";
const DERIVED_DATASET: &str = "units-by-derived-district";
const STORED_TEMPORAL_DATASET: &str = "units-by-stored-district-temporal";
const STORED_FLOW_DATASET: &str = "units-by-stored-district-flow";

const GEOGRAPHY_SQL: &str = "SELECT
  u.id AS id,
  a.district AS district
FROM registry_source.unit AS u
LEFT JOIN registry_source.district_assignment AS a
  ON a.unit = u.id
  AND a.valid_from <= registry_context.evaluation_date()
  AND (a.valid_to IS NULL OR registry_context.evaluation_date() < a.valid_to)";

fn registry_source() -> Value {
    let unit_fields = json!([
        "code",
        "stored-district",
        "valid-from",
        "valid-to",
        "district"
    ]);
    let unit_stored = json!(["code", "stored-district", "valid-from", "valid-to"]);
    let assignment_fields = json!(["unit", "district", "valid-from", "valid-to"]);
    let all_datasets = |operations: Value| {
        json!([
            {"dataset": DERIVED_DATASET, "operations": operations},
            {"dataset": STORED_TEMPORAL_DATASET, "operations": operations},
            {"dataset": STORED_FLOW_DATASET, "operations": operations}
        ])
    };
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": PACKAGE_ID,
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://statistics-geography.example.test",
            "timezone": "UTC"
        },
        "datasets": {"geography": {}},
        "vocabularies": {
            "district": {"values": ["district-a", "district-b"]}
        },
        "recordTypes": {
            "unit": {
                "primaryDataset": "geography",
                "route": "units",
                "mutationMode": "mutable",
                "classification": "public",
                "fields": [
                    {"id": "code", "type": "string", "maximumLength": 64, "required": true, "classification": "public"},
                    {"id": "stored-district", "type": "vocabulary-code", "vocabulary": "district", "required": true, "classification": "public"},
                    {"id": "valid-from", "type": "date", "required": true, "classification": "public"},
                    {"id": "valid-to", "type": "date", "classification": "public"}
                ],
                "temporal": {"startField": "valid-from", "endField": "valid-to"},
                "derived": [{
                    "id": "geography",
                    "sql": "sql/geography.sql",
                    "key": "id",
                    "fields": [{
                        "id": "district",
                        "type": "vocabulary-code",
                        "vocabulary": "district",
                        "classification": "public"
                    }]
                }]
            },
            "district-assignment": {
                "primaryDataset": "geography",
                "route": "district-assignments",
                "mutationMode": "mutable",
                "classification": "public",
                "fields": [
                    {"id": "unit", "type": "reference", "target": "unit", "required": true, "classification": "public"},
                    {"id": "district", "type": "vocabulary-code", "vocabulary": "district", "required": true, "classification": "public"},
                    {"id": "valid-from", "type": "date", "required": true, "classification": "public"},
                    {"id": "valid-to", "type": "date", "classification": "public"}
                ],
                "temporal": {"startField": "valid-from", "endField": "valid-to"},
                "constraints": [{
                    "type": "temporal-non-overlap",
                    "scopeFields": ["unit"],
                    "startField": "valid-from",
                    "endField": "valid-to"
                }]
            }
        },
        "accessProfiles": {
            "operator": {
                "principalClaim": "principal",
                "requiredScopes": ["geography:operate"],
                "permissions": {
                    "records": [
                        {
                            "recordType": "unit",
                            "operations": ["create", "get", "list", "patch"],
                            "readableFields": unit_fields,
                            "writableFields": unit_stored,
                            "filterableFields": unit_fields,
                            "allowCount": true,
                            "rowBoundaries": "unrestricted"
                        },
                        {
                            "recordType": "district-assignment",
                            "operations": ["create", "get", "list", "patch"],
                            "readableFields": assignment_fields,
                            "writableFields": assignment_fields,
                            "filterableFields": assignment_fields,
                            "rowBoundaries": "unrestricted"
                        }
                    ]
                }
            },
            "publisher": {
                "principalClaim": "principal",
                "requiredScopes": ["geography:publish"],
                "permissions": {
                    "records": [
                        {
                            "recordType": "unit",
                            "operations": ["list"],
                            "readableFields": unit_fields,
                            "filterableFields": unit_fields,
                            "allowCount": true,
                            "rowBoundaries": "unrestricted"
                        },
                        {
                            "recordType": "district-assignment",
                            "operations": ["get", "list"],
                            "readableFields": assignment_fields,
                            "rowBoundaries": "unrestricted"
                        }
                    ],
                    "datasets": all_datasets(json!(["publish", "read-releases"]))
                }
            },
            "reader": {
                "principalClaim": "principal",
                "requiredScopes": ["geography:read"],
                "permissions": {
                    "datasets": all_datasets(json!(["read-releases"]))
                }
            }
        },
        "statisticalDatasets": {
            (DERIVED_DATASET): {
                "recordType": "unit",
                "population": {"field": "code", "isNull": false},
                "period": {
                    "type": "stock",
                    "granularity": "month",
                    "firstPeriod": "2025-01",
                    "validity": "temporal"
                },
                "dimensions": ["district"],
                "disclosure": {"type": "exact-public-values"}
            },
            (STORED_TEMPORAL_DATASET): {
                "recordType": "unit",
                "population": {"field": "code", "isNull": false},
                "period": {
                    "type": "stock",
                    "granularity": "month",
                    "firstPeriod": "2025-01",
                    "validity": "temporal"
                },
                "dimensions": ["stored-district"],
                "disclosure": {"type": "exact-public-values"}
            },
            (STORED_FLOW_DATASET): {
                "recordType": "unit",
                "population": {"field": "code", "isNull": false},
                "period": {
                    "type": "flow",
                    "field": "valid-from",
                    "granularity": "month",
                    "firstPeriod": "2025-01"
                },
                "dimensions": ["stored-district"],
                "disclosure": {"type": "exact-public-values"}
            }
        }
    })
}

struct GeographyFixture {
    database: TestDatabase,
    migration_task: tokio::task::JoinHandle<()>,
    registry: Arc<registry_breg::CompiledRegistry>,
    app: axum::Router,
}

impl GeographyFixture {
    async fn start() -> Self {
        let project =
            parse_project_json(&serde_json::to_vec(&registry_source()).unwrap()).expect("parses");
        let compiled = Arc::new(
            compile_project_with_assets(
                &project,
                &[],
                &[ModuleAssetSource {
                    module: None,
                    path: "sql/geography.sql".to_owned(),
                    bytes: GEOGRAPHY_SQL.as_bytes().to_vec(),
                }],
                CompileProfile::Authoring,
            )
            .expect("geography statistical fixture compiles"),
        );

        let database = TestDatabase::create(4).await;
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("administrator installs btree_gist for temporal non-overlap");
        let (migration, migration_task) = database.connect_migration().await;
        database.provision_policy_roles(&compiled).await;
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
                label: "package-statistics-geography-1",
            },
        )
        .await
        .expect("runtime identity initializes");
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
            "statistics-geography-instance",
            lock_key,
            Duration::from_secs(2),
            audit.clone(),
        ));
        let statistics = Arc::new(PostgresStatisticsService::new(
            pool,
            compiled.clone(),
            identity.clone(),
            lock_key,
            Duration::from_secs(2),
            audit,
        ));
        let app = router(Arc::new(
            HttpService::new(
                compiled.clone(),
                ReadRuntimeIdentity {
                    package_revision: identity.activation_id,
                    schema_fingerprint: identity.schema_fingerprint,
                },
                records,
                Arc::new(AlwaysReady),
                cursors,
            )
            .with_postgres_mutations(mutations)
            .with_statistics(statistics),
        ));
        Self {
            database,
            migration_task,
            registry: compiled,
            app,
        }
    }

    async fn finish(self) {
        self.migration_task.abort();
        self.database.cleanup().await;
    }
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
        .expect("router returns a response")
}

async fn body_json(response: Response<Body>) -> Value {
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .expect("response body reads");
    serde_json::from_slice(&bytes).expect("response body is JSON")
}

struct CreatedRecord {
    id: String,
    etag: String,
}

async fn create_record(app: &axum::Router, route: &str, key: &str, data: Value) -> CreatedRecord {
    let response = send(
        app,
        Method::POST,
        &format!("/v1/records/{route}?accessProfile=operator"),
        claims("geo-operator", "geography:operate"),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", key),
        ],
        serde_json::to_vec(&json!({"data": data})).unwrap(),
    )
    .await;
    let status = response.status();
    let etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let value = body_json(response).await;
    assert_eq!(status, StatusCode::CREATED, "{route}: {value}");
    CreatedRecord {
        id: value["data"]["recordId"]
            .as_str()
            .expect("created recordId")
            .to_owned(),
        etag: etag.expect("created record carries etag"),
    }
}

async fn patch_record(
    app: &axum::Router,
    route: &str,
    id: &str,
    etag: &str,
    key: &str,
    ops: Value,
) -> String {
    let response = send(
        app,
        Method::PATCH,
        &format!("/v1/records/{route}/{id}?accessProfile=operator"),
        claims("geo-operator", "geography:operate"),
        &[
            ("content-type", "application/json-patch+json"),
            ("idempotency-key", key),
            ("if-match", etag),
        ],
        serde_json::to_vec(&ops).unwrap(),
    )
    .await;
    let status = response.status();
    let next_etag = response
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let value = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{route}/{id}: {value}");
    next_etag.expect("patched record carries etag")
}

async fn publish_release(app: &axum::Router, dataset: &str, period: &str, key: &str) -> Value {
    let response = send(
        app,
        Method::POST,
        &format!("/v1/statistics/{dataset}/releases/{period}/versions?accessProfile=publisher"),
        claims("geo-publisher", "geography:publish"),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", key),
        ],
        serde_json::to_vec(&json!({"status": "final"})).unwrap(),
    )
    .await;
    let status = response.status();
    let value = body_json(response).await;
    assert_eq!(status, StatusCode::CREATED, "{dataset}/{period}: {value}");
    value
}

async fn read_release(app: &axum::Router, dataset: &str, period: &str) -> Value {
    let response = send(
        app,
        Method::GET,
        &format!("/v1/statistics/{dataset}/releases/{period}?accessProfile=reader"),
        claims("geo-reader", "geography:read"),
        &[],
        Vec::new(),
    )
    .await;
    let status = response.status();
    let value = body_json(response).await;
    assert_eq!(status, StatusCode::OK, "{dataset}/{period}: {value}");
    value
}

fn counts_by_code(document: &Value, dimension: &str) -> (BTreeMap<String, u64>, u64) {
    let by_code = statistics_tables::table_cells(document, dimension)
        .iter()
        .map(|cell| {
            (
                cell["dimensions"][dimension]
                    .as_str()
                    .expect("dimension code is a string")
                    .to_owned(),
                cell["value"].as_u64().expect("exact count is an integer"),
            )
        })
        .collect();
    let total = statistics_tables::total_cells(document)[0]["value"]
        .as_u64()
        .expect("exact total is an integer");
    (by_code, total)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn derived_vocabulary_geography_keeps_reference_date_district_and_unknown_unassigned() {
    let fixture = GeographyFixture::start().await;
    assert!(
        fixture.registry.statistical_datasets()[DERIVED_DATASET].evaluation_date_dependent,
        "derived geography calling registry_context.evaluation_date() marks the dataset evaluation-date-dependent"
    );

    // Two active units from 2025-01-01: one assigned to district-a, one with no
    // assignment in force on either 2025-01-31 or 2025-02-28.
    let moving_unit = create_record(
        &fixture.app,
        "units",
        "create-moving-unit",
        json!({
            "code": "U-MOVING",
            "storedDistrict": "district-a",
            "validFrom": "2025-01-01",
            "validTo": null
        }),
    )
    .await;
    let _unassigned_unit = create_record(
        &fixture.app,
        "units",
        "create-unassigned-unit",
        json!({
            "code": "U-UNASSIGNED",
            "storedDistrict": "district-a",
            "validFrom": "2025-01-01",
            "validTo": null
        }),
    )
    .await;
    let first_assignment = create_record(
        &fixture.app,
        "district-assignments",
        "create-assignment-a",
        json!({
            "unit": moving_unit.id,
            "district": "district-a",
            "validFrom": "2025-01-01",
            "validTo": null
        }),
    )
    .await;

    // Earlier period (2025-01, reference date 2025-01-31): the moving unit is
    // in district-a, and the unit with no assignment lands in `_U` (unknown).
    let jan_v1_header =
        publish_release(&fixture.app, DERIVED_DATASET, "2025-01", "publish-jan-v1").await;
    assert_eq!(jan_v1_header["version"], 1);
    let jan_v1 = read_release(&fixture.app, DERIVED_DATASET, "2025-01").await;
    assert_eq!(jan_v1["periods"][0]["referenceDate"], "2025-01-31");
    assert_eq!(
        counts_by_code(&jan_v1, "district"),
        (
            BTreeMap::from([
                ("_U".to_owned(), 1),
                ("district-a".to_owned(), 1),
                ("district-b".to_owned(), 0),
            ]),
            2,
        )
    );

    // Move the unit from district-a to district-b effective 2025-02-15.
    // Close the earlier assignment before opening the new one (temporal non-overlap).
    patch_record(
        &fixture.app,
        "district-assignments",
        &first_assignment.id,
        &first_assignment.etag,
        "close-assignment-a",
        json!([{"op": "replace", "path": "/data/validTo", "value": "2025-02-15"}]),
    )
    .await;
    create_record(
        &fixture.app,
        "district-assignments",
        "create-assignment-b",
        json!({
            "unit": moving_unit.id,
            "district": "district-b",
            "validFrom": "2025-02-15",
            "validTo": null
        }),
    )
    .await;

    // Later period (2025-02, reference date 2025-02-28): the moving unit is in
    // district-b; the unassigned unit still lands in `_U`.
    let feb_v1_header =
        publish_release(&fixture.app, DERIVED_DATASET, "2025-02", "publish-feb-v1").await;
    assert_eq!(feb_v1_header["version"], 1);
    let feb_v1 = read_release(&fixture.app, DERIVED_DATASET, "2025-02").await;
    assert_eq!(feb_v1["periods"][0]["referenceDate"], "2025-02-28");
    assert_eq!(
        counts_by_code(&feb_v1, "district"),
        (
            BTreeMap::from([
                ("_U".to_owned(), 1),
                ("district-a".to_owned(), 0),
                ("district-b".to_owned(), 1),
            ]),
            2,
        )
    );

    // Correction of 2025-01 published AFTER the move still evaluates at
    // 2025-01-31 and keeps the moving unit in district-a.
    let jan_v2_header =
        publish_release(&fixture.app, DERIVED_DATASET, "2025-01", "publish-jan-v2").await;
    assert_eq!(jan_v2_header["version"], 2);
    let jan_v2 = read_release(&fixture.app, DERIVED_DATASET, "2025-01").await;
    assert_eq!(jan_v2["release"]["version"], 2);
    assert_eq!(jan_v2["periods"][0]["referenceDate"], "2025-01-31");
    assert_eq!(
        counts_by_code(&jan_v2, "district"),
        (
            BTreeMap::from([
                ("_U".to_owned(), 1),
                ("district-a".to_owned(), 1),
                ("district-b".to_owned(), 0),
            ]),
            2,
        )
    );

    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stored_dimension_reads_current_value_on_correction_for_temporal_stock_and_flow() {
    let fixture = GeographyFixture::start().await;
    assert!(
        !fixture.registry.statistical_datasets()[STORED_TEMPORAL_DATASET].evaluation_date_dependent,
        "a dataset reading only stored fields is not evaluation-date-dependent, even with stock validity: temporal"
    );
    assert!(
        !fixture.registry.statistical_datasets()[STORED_FLOW_DATASET].evaluation_date_dependent,
        "a flow dataset reading only stored fields is not evaluation-date-dependent"
    );

    let unit = create_record(
        &fixture.app,
        "units",
        "create-stored-unit",
        json!({
            "code": "U-STORED",
            "storedDistrict": "district-a",
            "validFrom": "2025-01-10",
            "validTo": null
        }),
    )
    .await;

    // Initial release of 2025-01 before overwrite counts district-a = 1 for both
    // stock (validity: temporal) and flow.
    for dataset in [STORED_TEMPORAL_DATASET, STORED_FLOW_DATASET] {
        publish_release(&fixture.app, dataset, "2025-01", &format!("v1-{dataset}")).await;
        let v1 = read_release(&fixture.app, dataset, "2025-01").await;
        assert_eq!(
            counts_by_code(&v1, "stored-district"),
            (
                BTreeMap::from([("district-a".to_owned(), 1), ("district-b".to_owned(), 0),]),
                1,
            ),
            "{dataset} v1 before overwrite"
        );
    }

    // Overwrite stored-district on the mutable unit record.
    patch_record(
        &fixture.app,
        "units",
        &unit.id,
        &unit.etag,
        "overwrite-stored-district",
        json!([{"op": "replace", "path": "/data/storedDistrict", "value": "district-b"}]),
    )
    .await;

    // A correction of 2025-01 reads the current value (district-b) for BOTH
    // stock with validity: temporal and flow: neither reads revision history.
    for dataset in [STORED_TEMPORAL_DATASET, STORED_FLOW_DATASET] {
        let v2_header =
            publish_release(&fixture.app, dataset, "2025-01", &format!("v2-{dataset}")).await;
        assert_eq!(v2_header["version"], 2);
        let v2 = read_release(&fixture.app, dataset, "2025-01").await;
        assert_eq!(
            counts_by_code(&v2, "stored-district"),
            (
                BTreeMap::from([("district-a".to_owned(), 0), ("district-b".to_owned(), 1),]),
                1,
            ),
            "{dataset} v2 after overwrite reads today's stored value"
        );
    }

    fixture.finish().await;
}

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}
