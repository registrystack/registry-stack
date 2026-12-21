// SPDX-License-Identifier: Apache-2.0
#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/pilot_acceptance_harness.rs"]
#[allow(dead_code)]
mod pilot_acceptance_harness;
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
use chrono::{Days, Utc};
use pilot_acceptance_harness::{response_json, PilotHarness};
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedClaimValue,
    VerifiedRequestClaims,
};
use registry_breg::audit::RegistryAudit;
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::cursor::CursorCodec;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    PostgresRecordReadService, PostgresStatisticsService, RegistryLockKey,
    RegistryStateTestIdentity,
};
use registry_breg::statistics::{current_period, PeriodGranularity};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use tower::Service as _;
use zeroize::Zeroizing;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn facility_statistics_match_count_twins_and_release_evaluation_date() {
    let harness = PilotHarness::start("facility").await;
    let today = Utc::now().date_naive();
    let current = current_period(PeriodGranularity::Month, today).unwrap();
    let prior_date = current.start.checked_sub_days(Days::new(1)).unwrap();
    let prior = current_period(PeriodGranularity::Month, prior_date).unwrap();
    let expiry = prior
        .reference_date
        .checked_add_days(Days::new(91))
        .unwrap();
    assert!(
        expiry
            > prior
                .reference_date
                .checked_add_days(Days::new(90))
                .unwrap()
    );
    assert!(expiry <= today.checked_add_days(Days::new(90)).unwrap());
    let north = harness.token_with_scopes(
        "facility-registry",
        &[("administrative_boundaries", json!(["north-district"]))],
        &["registry:facility:operate"],
    );
    let south = harness.token_with_scopes(
        "facility-registry",
        &[("administrative_boundaries", json!(["south-district"]))],
        &["registry:facility:operate"],
    );
    let publisher =
        harness.token_with_scopes("statistics", &[], &["registry:facility:statistics:publish"]);
    let reader =
        harness.token_with_scopes("statistics", &[], &["registry:facility:statistics:read"]);
    let mut first_north_permit = String::new();
    for (boundary, token) in [("north-district", &north), ("south-district", &south)] {
        let facility = create(&harness,"facilities",token,&format!("facility-{boundary}"),json!({
            "facilityCode":format!("F-{boundary}"),"displayName":boundary,"administrativeBoundary":boundary
        })).await;
        for index in 0..5 {
            let permit = create(&harness,"permits",token,&format!("permit-{boundary}-{index}"),json!({
                "permitNumber":format!("P-{boundary}-{index}"),"facility":facility,
                "permitType":"water-discharge","validFrom":"2025-01-01","validTo":expiry.to_string(),
                "administrativeBoundary":boundary,"importSource":"statistics-test",
                "sourceRecordId":format!("{boundary}-{index}")
            })).await;
            if boundary == "north-district" && index == 0 {
                first_north_permit = permit;
            }
        }
        if boundary == "north-district" {
            // Both boundary cases must be absent from current stock, including margins.
            for (suffix, from, until) in [
                (
                    "expired",
                    "2025-01-01".to_owned(),
                    Some(prior.reference_date.to_string()),
                ),
                ("future", current.end.to_string(), None),
            ] {
                create(&harness,"permits",token,&format!("permit-{suffix}"),json!({
                    "permitNumber":format!("P-{suffix}"),"facility":facility,"permitType":"water-discharge",
                    "validFrom":from,"validTo":until,"administrativeBoundary":boundary,
                    "importSource":"statistics-test","sourceRecordId":suffix
                })).await;
            }
        }
    }
    let mut stock_documents = Vec::new();
    for dataset in [
        "monthly-valid-permits-temporal",
        "monthly-valid-permits-fields",
    ] {
        let live = get(
            &harness,
            &format!(
                "/v1/statistics/{dataset}:live?accessProfile=facility-operator&from={0}&to={0}",
                current.code
            ),
            &north,
        )
        .await;
        assert_count_twins(
            &harness,
            &north,
            if dataset.ends_with("temporal") { "permits:as-of" } else { "permits" },
            &live,
            &format!(
                "permitType ne null and validFrom le '{0}' and (validTo eq null or validTo gt '{0}')",
                current.reference_date
            ),
        )
        .await;
        assert_eq!(cell(&live, "north-district", "true")["value"], 5);
        assert_eq!(cell(&live, "south-district", "_T")["value"], 0);
        let south_live = get(
            &harness,
            &format!("/v1/statistics/{dataset}:live?accessProfile=facility-operator"),
            &south,
        )
        .await;
        assert_eq!(cell(&south_live, "north-district", "_T")["value"], 0);
        assert_eq!(cell(&south_live, "south-district", "true")["value"], 5);
        let past = harness
            .send(
                Method::GET,
                &format!(
                    "/v1/statistics/{dataset}:live?accessProfile=facility-operator&from={0}&to={0}",
                    prior.code
                ),
                Some(&north),
                &[],
                Vec::new(),
            )
            .await;
        assert_eq!(past.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response_json(past).await["code"], "query.invalid");
        stock_documents.push(live);
        let published=harness.send_json(Method::POST,&format!("/v1/statistics/{dataset}/releases/{}/versions?accessProfile=statistics-publisher",prior.code),Some(&publisher),Some(&format!("publish-{dataset}")),json!({"status":"final"})).await;
        assert_eq!(
            published.status(),
            StatusCode::CREATED,
            "{}",
            response_json(published).await
        );
        let released = get(
            &harness,
            &format!(
                "/v1/statistics/{dataset}/releases/{}?accessProfile=statistics-reader",
                prior.code
            ),
            &reader,
        )
        .await;
        // Publication evaluates the derived dimension at the prior reference date,
        // not today: the five permits move from the true cell to the false cell.
        assert_eq!(cell(&released, "north-district", "false")["value"], 5);
        assert_eq!(cell(&released, "north-district", "true")["value"], 0);
        assert_eq!(cell(&released, "south-district", "false")["value"], 5);
        assert_eq!(
            released["periods"][0]["referenceDate"],
            prior.reference_date.to_string()
        );
    }
    assert_eq!(stock_documents[0]["tables"], stock_documents[1]["tables"]);
    let installation=create(&harness,"installations",&north,"installation",json!({
        "installationCode":"I-STATS","permit":first_north_permit,"administrativeBoundary":"north-district",
        "centroid":{"type":"Point","coordinates":[30.5,-9.5]},"areaValue":"1.0000","areaUnit":"hectare",
        "importSource":"statistics-test","sourceRecordId":"installation"
    })).await;
    for (index, quantity) in [(0, Some("5.000")), (1, None)] {
        let mut data = json!({"installation":installation,"administrativeBoundary":"north-district",
            "substanceCode":"nitrogen","periodStart":prior.start.checked_add_days(Days::new(index)).unwrap().to_string(),
            "periodEnd":prior.start.checked_add_days(Days::new(index + 1)).unwrap().to_string()});
        if let Some(quantity) = quantity {
            data["quantityValue"] = json!(quantity);
            data["quantityUnit"] = json!("kilogram");
        }
        create(
            &harness,
            "discharge-reports",
            &north,
            &format!("discharge-{index}"),
            data,
        )
        .await;
    }
    let flow=get(&harness,&format!("/v1/statistics/monthly-discharge-reports:live?accessProfile=facility-operator&from={0}&to={0}",prior.code),&north).await;
    assert_count_twins(
        &harness,
        &north,
        "discharge-reports",
        &flow,
        &format!(
            "substanceCode ne null and periodStart ge '{}' and periodStart lt '{}'",
            prior.start, prior.end
        ),
    )
    .await;
    harness.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_vocabulary_population_matches_the_authorized_list_count() {
    let database = postgres_harness::TestDatabase::create(3).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(partial_text_registry());
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("compiled schema installs");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            package_id: "statistics-partial-text-registry",
            database_id: "statistics-partial-text-database",
            label: "package-statistics-partial-text-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();

    let today = Utc::now().date_naive();
    let period = current_period(PeriodGranularity::Month, today).expect("current month resolves");
    seed_partial_text_permits(&database, &compiled, period.start, &identity.activation_id).await;
    let app = partial_text_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive("statistics-partial-text-registry").expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x62; 32].into())
                .expect("audit profile is keyed"),
        ),
    );
    let claims = partial_text_claims();
    let population = "permitType in ('air-emissions')";
    let period_filter = format!(
        "{population} and validFrom ge '{}' and validFrom lt '{}'",
        period.start, period.end
    );
    let encoded_filter: String = period_filter
        .bytes()
        .map(|byte| format!("%{byte:02X}"))
        .collect();
    let counted = partial_text_json(
        partial_text_send(
            &app,
            Method::GET,
            &format!(
                "/v1/records/permits?accessProfile=facility-operator&$count=true&limit=1&$filter={encoded_filter}"
            ),
            claims.clone(),
        )
        .await,
    )
    .await;
    assert_eq!(counted["count"], 2);

    let statistics = partial_text_json(
        partial_text_send(
            &app,
            Method::GET,
            &format!(
                "/v1/statistics/monthly-air-permits:live?accessProfile=facility-operator&from={0}&to={0}",
                period.code
            ),
            claims,
        )
        .await,
    )
    .await;
    assert_eq!(
        statistics["dataset"]["population"],
        r#"{"field":"permit-type","in":["air-emissions"]}"#
    );
    let total = &statistics_tables::total_cells(&statistics)[0];
    assert_eq!(total["value"], counted["count"]);
    assert_eq!(total["value"], 2);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_dimension_totals_and_unknown_cells_match_hand_computed_counts() {
    let database = postgres_harness::TestDatabase::create(3).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(cube_registry());
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("compiled schema installs");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            package_id: "statistics-cube-registry",
            database_id: "statistics-cube-database",
            label: "package-statistics-cube-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();

    let today = Utc::now().date_naive();
    let period = current_period(PeriodGranularity::Month, today).expect("current month resolves");
    let entity = &compiled.entities()["permit"];
    let table = quote_stock_identifier(&entity.physical_table);
    let permit_type = quote_stock_identifier(&entity.fields["permit-type"].physical_name);
    let from = quote_stock_identifier(&entity.fields["valid-from"].physical_name);
    let region = quote_stock_identifier(&entity.fields["region"].physical_name);
    let sql = format!(
        "INSERT INTO registry_data.{table}
             (record_id, record_revision, record_lifecycle, active_package_revision,
              {permit_type}, {from}, {region})
         VALUES ($1::text::uuid, 1, 'active', $5, $2, $3, $4)"
    );
    let rows: [(&str, Option<&str>); 7] = [
        ("air", Some("north")),
        ("air", Some("north")),
        ("air", Some("south")),
        ("air", None),
        ("water", Some("north")),
        ("water", None),
        ("water", None),
    ];
    for (index, (kind, jurisdiction)) in rows.iter().enumerate() {
        let id = format!("00000000-0000-4000-8000-{:012}", index + 1);
        database
            .admin
            .execute(
                &sql,
                &[
                    &id,
                    kind,
                    &period.start,
                    jurisdiction,
                    &identity.activation_id,
                ],
            )
            .await
            .expect("cube permit fixture inserts");
    }
    let app = partial_text_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive("statistics-cube-registry").expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x64; 32].into())
                .expect("audit profile is keyed"),
        ),
    );
    let document = partial_text_json(
        partial_text_send(
            &app,
            Method::GET,
            &format!(
                "/v1/statistics/permits-by-type-and-region:live?accessProfile=facility-operator&from={0}&to={0}",
                period.code
            ),
            partial_text_claims(),
        )
        .await,
    )
    .await;
    assert_eq!(
        statistics_tables::table_ids(&document),
        vec!["permit-type.region", "permit-type", "region", "_total"]
    );
    let observed: BTreeMap<(String, String), u64> = statistics_tables::all_cells(&document)
        .into_iter()
        .map(|cell| {
            let dims = cell["dimensions"].as_object().expect("dimensions object");
            assert!(
                dims.values().all(|code| code != "_T"),
                "_T must not appear in cell dimensions: {cell}"
            );
            (
                (
                    dims.get("permit-type")
                        .and_then(Value::as_str)
                        .unwrap_or("_T")
                        .to_owned(),
                    dims.get("region")
                        .and_then(Value::as_str)
                        .unwrap_or("_T")
                        .to_owned(),
                ),
                cell["value"].as_u64().expect("live cells are exact"),
            )
        })
        .collect();
    let expected: BTreeMap<(String, String), u64> = [
        ("air", "north", 2),
        ("air", "south", 1),
        ("air", "_U", 1),
        ("air", "_T", 4),
        ("water", "north", 1),
        ("water", "south", 0),
        ("water", "_U", 2),
        ("water", "_T", 3),
        ("_T", "north", 3),
        ("_T", "south", 1),
        ("_T", "_U", 3),
        ("_T", "_T", 7),
    ]
    .into_iter()
    .map(|(kind, jurisdiction, value)| ((kind.to_owned(), jurisdiction.to_owned()), value))
    .collect();
    assert_eq!(observed, expected);
    assert_eq!(statistics_tables::all_cells(&document).len(), 12);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn twelve_dimensions_run_as_one_cube_and_every_total_is_served() {
    let database = postgres_harness::TestDatabase::create(3).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(twelve_dimension_registry());
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("compiled schema installs");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            package_id: "statistics-twelve-registry",
            database_id: "statistics-twelve-database",
            label: "package-statistics-twelve-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();

    let today = Utc::now().date_naive();
    let period = current_period(PeriodGranularity::Month, today).expect("current month resolves");
    let entity = &compiled.entities()["permit"];
    let table = quote_stock_identifier(&entity.physical_table);
    let from = quote_stock_identifier(&entity.fields["valid-from"].physical_name);
    let dimension_columns = (0..12)
        .map(|index| {
            quote_stock_identifier(&entity.fields[&format!("dimension-{index:02}")].physical_name)
        })
        .collect::<Vec<_>>();
    let sql = format!(
        "INSERT INTO registry_data.{table}
             (record_id, record_revision, record_lifecycle, active_package_revision, {from}, {})
         VALUES ($1::text::uuid, 1, 'active', $2, $3, {})",
        dimension_columns.join(", "),
        ["'only'"; 12].join(", ")
    );
    for index in 1..=3 {
        let id = format!("00000000-0000-4000-8000-{index:012}");
        database
            .admin
            .execute(&sql, &[&id, &identity.activation_id, &period.start])
            .await
            .expect("twelve-dimension fixture inserts");
    }
    let app = partial_text_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive("statistics-twelve-registry").expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x65; 32].into())
                .expect("audit profile is keyed"),
        ),
    );
    let document = partial_text_json(
        partial_text_send(
            &app,
            Method::GET,
            &format!(
                "/v1/statistics/permits-by-twelve-dimensions:live?accessProfile=facility-operator&from={0}&to={0}",
                period.code
            ),
            partial_text_claims(),
        )
        .await,
    )
    .await;
    assert_eq!(document["tables"].as_array().unwrap().len(), 4096);
    let cells = statistics_tables::all_cells(&document);
    assert_eq!(cells.len(), 4096);
    assert!(cells.iter().all(|cell| cell["value"] == 3));
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stock_counts_a_record_on_its_last_day_whichever_way_the_validity_is_named() {
    let database = postgres_harness::TestDatabase::create(3).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(last_day_registry());
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("compiled schema installs");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            package_id: "statistics-last-day-registry",
            database_id: "statistics-last-day-database",
            label: "package-statistics-last-day-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();

    // The registry's zone is UTC, so the current period's reference date is
    // today's UTC date.
    let today = Utc::now().date_naive();
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    let period = current_period(PeriodGranularity::Month, today).expect("current month resolves");
    let entity = &compiled.entities()["permit"];
    let table = quote_stock_identifier(&entity.physical_table);
    let boundary = quote_stock_identifier(&entity.fields["administrative-boundary"].physical_name);
    let from = quote_stock_identifier(&entity.fields["valid-from"].physical_name);
    let through = quote_stock_identifier(&entity.fields["valid-through"].physical_name);
    let sql = format!(
        "INSERT INTO registry_data.{table}
             (record_id, record_revision, record_lifecycle, active_package_revision,
              {boundary}, {from}, {through})
         VALUES ($1::text::uuid, 1, 'active', $2, 'north-district', '2025-01-01', $3)"
    );
    for (id, last_day) in [
        ("00000000-0000-4000-8000-000000000201", today),
        ("00000000-0000-4000-8000-000000000202", today),
        ("00000000-0000-4000-8000-000000000203", yesterday),
        ("00000000-0000-4000-8000-000000000204", yesterday),
    ] {
        database
            .admin
            .execute(&sql, &[&id, &identity.activation_id, &last_day])
            .await
            .expect("last-day permit fixture inserts");
    }
    let app = partial_text_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive("statistics-last-day-registry").expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x62; 32].into())
                .expect("audit profile is keyed"),
        ),
    );
    for dataset in ["permits-in-force-temporal", "permits-in-force-fields"] {
        let statistics = partial_text_json(
            partial_text_send(
                &app,
                Method::GET,
                &format!(
                    "/v1/statistics/{dataset}:live?accessProfile=facility-operator&from={0}&to={0}",
                    period.code
                ),
                partial_text_claims(),
            )
            .await,
        )
        .await;
        let total = &statistics_tables::total_cells(&statistics)[0];
        assert_eq!(
            total["value"], 2,
            "{dataset} counts the two permits whose last day is today and not the two that ended yesterday: {statistics}"
        );
    }
    database.cleanup().await;
}

/// Permits in force from `valid-from` through the inclusive `valid-through`,
/// counted once through the temporal declaration and once by naming the
/// same fields.
fn last_day_registry() -> registry_breg::CompiledRegistry {
    let source = json!({"datasets":{"facility": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"statistics-last-day-registry","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://statistics-last-day.example.test","timezone":"UTC"
        },
        "recordTypes":{"permit": {"primaryDataset":"facility","route":"permits","mutationMode":"mutable",
            "fields":[
                {"id":"valid-from","type":"date","required":true,"classification":"internal"},
                {"id":"valid-through","type":"date","classification":"internal"},
                {"id":"administrative-boundary","type":"vocabulary-code","vocabulary":"administrative-boundary","required":true,"classification":"internal"}
            ],
            "temporal":{"startField":"valid-from","lastDayField":"valid-through"}
        }},
        "accessProfiles":{"facility-operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
                "recordType":"permit","operations":["list"],
                "readableFields":["valid-from","valid-through","administrative-boundary"],
                "filterableFields":["valid-from","valid-through","administrative-boundary"],
                "allowCount":true,
                "rowBoundaries":"unrestricted"
            }],"datasets":[
                {"dataset":"permits-in-force-temporal","operations":["read-live"]},
                {"dataset":"permits-in-force-fields","operations":["read-live"]}
            ]}
        }},
        "vocabularies":{"administrative-boundary": {"values":["north-district","south-district"]}},
        "statisticalDatasets":{"permits-in-force-temporal": {"recordType":"permit","population":{"field":"valid-from","isNull":false},
                "period":{"type":"stock","granularity":"month","firstPeriod":"2025-01","validity":"temporal"},
                "dimensions":["administrative-boundary"],
                "disclosure":{"type":"minimum-count-and-rounding","minimumCount":3,"roundingBase":2,"contributor":{"type":"each-record"}}
            }, "permits-in-force-fields": {"recordType":"permit","population":{"field":"valid-from","isNull":false},
                "period":{"type":"stock","granularity":"month","firstPeriod":"2025-01",
                    "validity":{"from":"valid-from","until":"valid-through"}},
                "dimensions":["administrative-boundary"],
                "disclosure":{"type":"minimum-count-and-rounding","minimumCount":3,"roundingBase":2,"contributor":{"type":"each-record"}}
            }}
    });
    let bytes = serde_json::to_vec(&source).expect("last-day fixture serializes");
    let project = parse_project_json(&bytes).expect("last-day fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("last-day statistical datasets compile")
}

fn twelve_dimension_registry() -> registry_breg::CompiledRegistry {
    let dimension_ids = (0..12)
        .map(|index| format!("dimension-{index:02}"))
        .collect::<Vec<_>>();
    let mut fields =
        vec![json!({"id":"valid-from","type":"date","required":true,"classification":"internal"})];
    let mut vocabularies = serde_json::Map::new();
    for id in &dimension_ids {
        fields.push(json!({
            "id":id,"type":"vocabulary-code","vocabulary":id,
            "required":true,"classification":"internal"
        }));
        vocabularies.insert(id.clone(), json!({"values":["only"]}));
    }
    let mut readable = vec!["valid-from".to_owned()];
    readable.extend(dimension_ids.iter().cloned());
    let source = json!({"datasets":{"facility": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"statistics-twelve-registry","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://statistics-twelve.example.test","timezone":"UTC"
        },
        "recordTypes":{"permit": {"primaryDataset":"facility","route":"permits","mutationMode":"mutable",
            "fields":fields
        }},
        "accessProfiles":{"facility-operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
                "recordType":"permit","operations":["list"],
                "readableFields":readable,
                "filterableFields":readable,
                "allowCount":true,
                "rowBoundaries":"unrestricted"
            }],"datasets":[{"dataset":"permits-by-twelve-dimensions","operations":["read-live"]}]}
        }},
        "vocabularies":vocabularies,
        "statisticalDatasets":{"permits-by-twelve-dimensions": {"recordType":"permit","population":{"field":"valid-from","isNull":false},
            "period":{"type":"flow","field":"valid-from","granularity":"month","firstPeriod":"2025-01"},
            "dimensions":dimension_ids,
            "disclosure":{"type":"minimum-count-and-rounding","minimumCount":3,"roundingBase":2,"contributor":{"type":"each-record"}}
        }}
    });
    let bytes = serde_json::to_vec(&source).expect("twelve-dimension fixture serializes");
    let project = parse_project_json(&bytes).expect("twelve-dimension fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("twelve-dimension statistical dataset compiles")
}

fn cube_registry() -> registry_breg::CompiledRegistry {
    let source = json!({"datasets":{"facility": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"statistics-cube-registry","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://statistics-cube.example.test","timezone":"UTC"
        },
        "recordTypes":{"permit": {"primaryDataset":"facility","route":"permits","mutationMode":"mutable",
            "fields":[
                {"id":"permit-type","type":"vocabulary-code","vocabulary":"permit-type","required":true,"classification":"internal"},
                {"id":"valid-from","type":"date","required":true,"classification":"internal"},
                {"id":"region","type":"vocabulary-code","vocabulary":"region","required":false,"classification":"internal"}
            ]
        }},
        "accessProfiles":{"facility-operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
                "recordType":"permit","operations":["list"],
                "readableFields":["permit-type","valid-from","region"],
                "filterableFields":["permit-type","valid-from","region"],
                "allowCount":true,
                "rowBoundaries":"unrestricted"
            }],"datasets":[{"dataset":"permits-by-type-and-region","operations":["read-live"]}]}
        }},
        "vocabularies":{"permit-type": {"values":["air","water"]}, "region": {"values":["north","south"]}},
        "statisticalDatasets":{"permits-by-type-and-region": {"recordType":"permit","population":{"field":"valid-from","isNull":false},
            "period":{"type":"flow","field":"valid-from","granularity":"month","firstPeriod":"2025-01"},
            "dimensions":["permit-type","region"],
            "disclosure":{"type":"minimum-count-and-rounding","minimumCount":3,"roundingBase":2,"contributor":{"type":"each-record"}}
        }}
    });
    let bytes = serde_json::to_vec(&source).expect("cube fixture serializes");
    let project = parse_project_json(&bytes).expect("cube fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("two-dimension statistical dataset compiles")
}

fn partial_text_registry() -> registry_breg::CompiledRegistry {
    let source = json!({"datasets":{"facility": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"statistics-partial-text-registry","version":"1","defaultLanguage":"en",
            "canonicalBaseIri":"https://statistics-partial-text.example.test","timezone":"UTC"
        },
        "recordTypes":{"permit": {"primaryDataset":"facility","route":"permits","mutationMode":"mutable",
            "fields":[
                {"id":"permit-type","type":"vocabulary-code","vocabulary":"permit-type","required":true,"classification":"internal"},
                {"id":"valid-from","type":"date","required":true,"classification":"internal"},
                {"id":"administrative-boundary","type":"vocabulary-code","vocabulary":"administrative-boundary","required":true,"classification":"internal"}
            ]
        }},
        "accessProfiles":{"facility-operator": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
                "recordType":"permit","operations":["list"],
                "readableFields":["permit-type","valid-from","administrative-boundary"],
                "filterableFields":["permit-type","valid-from","administrative-boundary"],
                "allowCount":true,
                "rowBoundaries":[{"field":"administrative-boundary","claim":"administrative_boundaries","operator":"in"}]
            }],"datasets":[{"dataset":"monthly-air-permits","operations":["read-live"]}]}
        }},
        "vocabularies":{"permit-type": {"values":["air-emissions","water-discharge"]}, "administrative-boundary": {"values":["north-district","south-district"]}},
        "statisticalDatasets":{"monthly-air-permits": {"recordType":"permit","population":{"field":"permit-type","in":["air-emissions"]},
            "period":{"type":"flow","field":"valid-from","granularity":"month","firstPeriod":"2025-01"},
            "dimensions":["administrative-boundary"],
            "disclosure":{"type":"minimum-count-and-rounding","minimumCount":3,"roundingBase":2,"contributor":{"type":"each-record"}}
        }}
    });
    let bytes = serde_json::to_vec(&source).expect("partial-text fixture serializes");
    let project = parse_project_json(&bytes).expect("partial-text fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("partial-text statistical population compiles")
}

async fn seed_partial_text_permits(
    database: &postgres_harness::TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    valid_from: chrono::NaiveDate,
    active_package_revision: &str,
) {
    let entity = &registry.entities()["permit"];
    let table = quote_stock_identifier(&entity.physical_table);
    let permit_type = quote_stock_identifier(&entity.fields["permit-type"].physical_name);
    let from = quote_stock_identifier(&entity.fields["valid-from"].physical_name);
    let boundary = quote_stock_identifier(&entity.fields["administrative-boundary"].physical_name);
    let sql = format!(
        "INSERT INTO registry_data.{table}
             (record_id, record_revision, record_lifecycle, active_package_revision,
              {permit_type}, {from}, {boundary})
         VALUES ($1::text::uuid, 1, 'active', $5, $2, $3, $4)"
    );
    for (id, kind, jurisdiction) in [
        (
            "00000000-0000-4000-8000-000000000101",
            "air-emissions",
            "north-district",
        ),
        (
            "00000000-0000-4000-8000-000000000102",
            "air-emissions",
            "north-district",
        ),
        (
            "00000000-0000-4000-8000-000000000103",
            "water-discharge",
            "north-district",
        ),
        (
            "00000000-0000-4000-8000-000000000104",
            "air-emissions",
            "south-district",
        ),
    ] {
        database
            .admin
            .execute(
                &sql,
                &[
                    &id,
                    &kind,
                    &valid_from,
                    &jurisdiction,
                    &active_package_revision,
                ],
            )
            .await
            .expect("partial-text permit fixture inserts");
    }
}

fn partial_text_router(
    pool: registry_breg::postgres::RuntimePool,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    audit: RegistryAudit,
) -> axum::Router {
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x63; 32]), Duration::from_secs(300))
            .expect("cursor key is valid"),
    );
    let records = Arc::new(PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit.clone(),
        cursors.clone(),
    ));
    let statistics = Arc::new(PostgresStatisticsService::new(
        pool,
        registry.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit,
    ));
    router(Arc::new(
        HttpService::new(
            registry,
            ReadRuntimeIdentity {
                package_revision: identity.activation_id,
                schema_fingerprint: identity.schema_fingerprint,
            },
            records,
            Arc::new(PartialTextReady),
            cursors,
        )
        .with_statistics(statistics),
    ))
}

fn partial_text_claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "principal",
        "partial-text-count-twin",
        BTreeSet::new(),
        None,
        BTreeMap::from([(
            "administrative_boundaries".to_owned(),
            VerifiedClaimValue::direct_string_set(["north-district"])
                .expect("boundary claim is a verified string set"),
        )]),
    )
    .expect("partial-text claims are valid")
}

async fn partial_text_send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    claims: VerifiedRequestClaims,
) -> Response<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("partial-text request builds");
    request.extensions_mut().insert(claims);
    let mut app = app.clone();
    app.call(request).await.expect("router returns a response")
}

async fn partial_text_json(response: Response<Body>) -> Value {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .expect("partial-text response reads");
    let value: Value = serde_json::from_slice(&bytes).expect("partial-text response is JSON");
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

fn quote_stock_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

struct PartialTextReady;

impl ReadinessProbe for PartialTextReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

async fn create(
    harness: &PilotHarness,
    collection: &str,
    token: &str,
    key: &str,
    data: Value,
) -> String {
    let response = harness
        .send_json(
            Method::POST,
            &format!("/v1/records/{collection}?accessProfile=facility-operator"),
            Some(token),
            Some(key),
            json!({"data":data}),
        )
        .await;
    let status = response.status();
    let value = response_json(response).await;
    assert_eq!(status, StatusCode::CREATED, "{collection} {key}: {value}");
    value["data"]["recordId"].as_str().unwrap().to_owned()
}

async fn get(harness: &PilotHarness, uri: &str, token: &str) -> Value {
    let response = harness
        .send(Method::GET, uri, Some(token), &[], Vec::new())
        .await;
    let status = response.status();
    let value = response_json(response).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    value
}

fn cell<'a>(document: &'a Value, boundary: &str, boolean: &str) -> &'a Value {
    let (table_id, dims): (&str, Vec<(&str, &str)>) = match (boundary, boolean) {
        ("_T", "_T") => ("_total", Vec::new()),
        (b, "_T") => (
            "administrative-boundary",
            vec![("administrative-boundary", b)],
        ),
        ("_T", e) => ("expiring-soon", vec![("expiring-soon", e)]),
        (b, e) => (
            "administrative-boundary.expiring-soon",
            vec![("administrative-boundary", b), ("expiring-soon", e)],
        ),
    };
    statistics_tables::table_cells(document, table_id)
        .iter()
        .find(|cell| {
            cell["dimensions"].as_object().is_some_and(|map| {
                map.len() == dims.len()
                    && dims
                        .iter()
                        .all(|(field, code)| map.get(*field).and_then(Value::as_str) == Some(*code))
            })
        })
        .unwrap_or_else(|| panic!("no cell for ({boundary}, {boolean}) in table `{table_id}`"))
}

async fn assert_count_twins(
    harness: &PilotHarness,
    token: &str,
    collection: &str,
    document: &Value,
    population: &str,
) {
    let unit = document["dataset"]["unitType"].as_str().unwrap();
    let entity = &harness.registry.entities()[unit];
    for cell in statistics_tables::all_cells(document) {
        let mut filter = population.to_owned();
        for (field, code) in cell["dimensions"].as_object().unwrap() {
            let code = code.as_str().unwrap();
            assert_ne!(code, "_T", "_T must not appear in cell dimensions: {cell}");
            let api = &entity
                .stored_fields
                .iter()
                .map(|field| &field.logical)
                .chain(entity.derived_fields.values().map(|field| &field.logical))
                .find(|candidate| candidate.id == *field)
                .unwrap()
                .api_name;
            let literal = match code {
                "_U" => "null".to_owned(),
                "true" | "false" => code.to_owned(),
                _ => format!("'{}'", code.replace('\'', "''")),
            };
            filter.push_str(&format!(" and {api} eq {literal}"));
        }
        let encoded_filter: String = filter.bytes().map(|byte| format!("%{byte:02X}")).collect();
        let mut query =
            format!("accessProfile=facility-operator&$count=true&limit=1&$filter={encoded_filter}");
        if collection.ends_with(":as-of") {
            query.push_str(&format!(
                "&asOf={}",
                document["periods"][0]["referenceDate"].as_str().unwrap()
            ));
        }
        let counted = get(harness, &format!("/v1/records/{collection}?{query}"), token).await;
        assert_eq!(cell["value"], counted["count"], "{filter}");
    }
}
