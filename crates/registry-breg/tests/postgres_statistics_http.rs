// SPDX-License-Identifier: Apache-2.0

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
use axum::http::{HeaderName, Method, Request, Response, StatusCode};
use chrono::{Datelike, Days, NaiveDate, Utc};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, set_request_deadline_for_test, HttpService, ReadRuntimeIdentity, ReadinessProbe,
    ServiceFuture, VerifiedClaimValue, VerifiedRequestClaims,
};
use registry_breg::audit::RegistryAudit;
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::cursor::CursorCodec;
use registry_breg::generated_ddl::SOURCE_VIEW_REVISION_COLUMN;
use registry_breg::mutation::install_mutation_schema;
use registry_breg::postgres::{
    begin_record_transaction_as_role_for_test, initialize_compiled_registry_state_for_test,
    install_compiled_schema, verify_catalog_identity_for_catalog, ClaimContext,
    ExpectedManagedCatalog, PostgresRecordReadService, PostgresStatisticsService, RegistryLockKey,
    RegistryStateTestIdentity, StatisticsPublishPause, StatisticsWithdrawalPause,
};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use tower::Service as _;
use zeroize::Zeroizing;

const PACKAGE_ID: &str = "statistics-http-registry";
const DATABASE_ID: &str = "statistics-http-database";
const PRINCIPAL_CANARY: &str = "statistics-principal-must-not-enter-audit";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn predecessor_catalog_refuses_statistics_until_the_next_normal_schema_apply() {
    let database = TestDatabase::create(2).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-upgrade-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    let catalog = ExpectedManagedCatalog::compiled(&compiled);

    migration
        .batch_execute(
            "DROP FUNCTION registry_internal.withdraw_statistical_release(text, text, bigint, text);
             DROP TABLE registry_internal.registry_statistical_release_contents;
             DROP TABLE registry_internal.registry_statistical_release_withdrawals;
             DROP TABLE registry_internal.registry_statistical_release_versions;",
        )
        .await
        .expect("fixture restores the predecessor catalog without release storage");
    assert!(
        verify_catalog_identity_for_catalog(
            &migration,
            &identity,
            &catalog,
            &database.migration_role,
            &database.runtime_role,
        )
        .await
        .is_err(),
        "startup must reject an activated package whose managed release catalog is absent"
    );

    install_mutation_schema(&migration, &database.runtime_role)
        .await
        .expect("the ordinary next engine schema apply installs release storage");
    verify_catalog_identity_for_catalog(
        &migration,
        &identity,
        &catalog,
        &database.migration_role,
        &database.runtime_role,
    )
    .await
    .expect("the same activated package passes exact catalog verification after apply");
    migration_task.abort();

    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x71; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let live = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=analyst&from={0}&to={0}",
            month_code(today)
        ),
        Some(claims("analyst", true)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(live.status(), StatusCode::OK);
    assert_eq!(total_cell(&body_json(live).await, &month_code(today)), 0);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn statistical_http_full_journey_preserves_visibility_release_and_withdrawal_rules() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-http-1",
        },
    )
    .await
    .expect("runtime identity and empty history baseline initialize");
    migration_task.abort();

    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let current_period = month_code(today);
    let prior_date = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let prior_period = month_code(prior_date);
    seed_records(&pool, lock_key, &identity, &compiled, today, prior_date).await;

    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x72; 32].into())
            .expect("audit profile is keyed"),
    );
    let trace = Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = statistics_router(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        audit,
        trace.clone(),
        None,
    );

    // A request without verified claims is refused before any dataset is
    // read, and the refusal must not depend on the authenticated refusal
    // journal. A declared dataset route answers that authentication is
    // required; an undeclared path keeps the concealed answer.
    let before_unauthenticated = database.audit_records().len();
    for faulted in [false, true] {
        if faulted {
            database
                .audit_capture()
                .fail_on(registry_breg::audit::AUDIT_SCHEMA, "refusal");
        }
        for (path, status) in [
            (
                "/v1/statistics/records-by-category:live",
                StatusCode::UNAUTHORIZED,
            ),
            (
                "/v1/statistics/unknown-id-canary:live",
                StatusCode::NOT_FOUND,
            ),
            (
                "/v1/statistics/unknown/route/garbage",
                StatusCode::NOT_FOUND,
            ),
        ] {
            let unauthenticated = send(&app, Method::GET, path, None, &[], Vec::new()).await;
            assert_eq!(unauthenticated.status(), status, "{path}");
        }
        assert_eq!(database.audit_records().len(), before_unauthenticated);
        assert!(
            trace.lock().unwrap().is_empty(),
            "an unauthenticated refusal performs no database work"
        );
    }
    database.audit_capture().restore();
    for (method, audited_method) in [
        (Method::POST, "POST"),
        (Method::GET, "GET"),
        (Method::PATCH, "PATCH"),
        (Method::DELETE, "DELETE"),
        (Method::PUT, "PUT"),
        (Method::OPTIONS, "OPTIONS"),
        (Method::HEAD, "HEAD"),
        (Method::from_bytes(b"METHOD-CANARY").unwrap(), "OTHER"),
    ] {
        for path in [
            "/v1/statistics/unknown-id-canary:live",
            "/v1/statistics/unknown/route/garbage",
        ] {
            let before = database.audit_records().len();
            let unknown = send(
                &app,
                method.clone(),
                path,
                Some(claims("reader", false)),
                &[],
                Vec::new(),
            )
            .await;
            assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
            let records = database.audit_records();
            assert_eq!(
                records.len(),
                before + 1,
                "authenticated unknown routes are journaled"
            );
            let refusal = records.last().unwrap();
            assert_eq!(refusal["phase"], "refusal");
            assert_eq!(refusal["method"], audited_method);
            assert_eq!(refusal["operationId"], "statistics.unknown");
            assert!(!refusal.to_string().contains("unknown-id-canary"));
            assert!(!refusal.to_string().contains("METHOD-CANARY"));
        }
    }
    let wrong_method = send(
        &app,
        Method::POST,
        "/v1/statistics/records-by-category:live",
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(wrong_method.status(), StatusCode::NOT_FOUND);
    let records = database.audit_records();
    let refusal = records.last().unwrap();
    assert_eq!(refusal["method"], "POST");
    assert_eq!(refusal["operationId"], "statistics.unknown");

    let analyst = claims("analyst", true);
    let count = send(
        &app,
        Method::GET,
        "/v1/records/records?accessProfile=analyst&$filter=active%20eq%20true&$count=true&limit=1",
        Some(analyst.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(count.status(), StatusCode::OK);
    let count = body_json(count).await["count"]
        .as_u64()
        .expect("ordinary list returns its authorized count");
    assert_eq!(count, 8, "the row boundary excludes the other jurisdiction");

    let live = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=analyst&from={prior_period}&to={current_period}"
        ),
        Some(analyst.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(live.status(), StatusCode::OK);
    assert!(live.headers().contains_key("repr-digest"));
    let live = body_json(live).await;
    assert_eq!(
        total_cell(&live, &prior_period) + total_cell(&live, &current_period),
        count
    );
    assert_eq!(live["live"]["accessProfile"], "analyst");
    assert!(live.get("disclosure").is_none());

    let wide_live = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=analyst-wide&from={prior_period}&to={current_period}"
        ),
        Some(claims("analyst-wide", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(wide_live.status(), StatusCode::OK);
    let wide_live = body_json(wide_live).await;
    assert_eq!(
        total_cell(&wide_live, &prior_period) + total_cell(&wide_live, &current_period),
        10
    );
    // These exact prior-period counts are what a release must never retain.
    assert_eq!(
        category_cells(&wide_live, &prior_period),
        json!([["a", 6, "exact"], ["b", 1, "exact"], ["_T", 7, "exact"]])
    );

    let default_live = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?from={current_period}&to={current_period}"
        ),
        Some(analyst.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(default_live.status(), StatusCode::OK);
    assert_eq!(
        body_json(default_live).await["live"]["accessProfile"],
        "analyst"
    );

    let authorized_bad_query = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category:live?accessProfile=analyst&unknown=value",
        Some(analyst.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(authorized_bad_query.status(), StatusCode::BAD_REQUEST);

    let before_first = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category:live?accessProfile=analyst&from=2024-12&to=2024-12",
        Some(analyst.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(before_first.status(), StatusCode::BAD_REQUEST);

    let reader = claims("reader", false);
    let reader_metadata = send(
        &app,
        Method::GET,
        "/v1/registry?accessProfile=reader",
        Some(reader.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(reader_metadata.status(), StatusCode::OK);
    let reader_metadata = body_json(reader_metadata).await;
    assert!(reader_metadata["recordTypes"]
        .as_array()
        .is_some_and(Vec::is_empty));
    assert_eq!(
        reader_metadata["statisticalDatasets"][0]["id"],
        "records-by-category"
    );
    assert!(reader_metadata["statisticalDatasets"][0]["operations"]
        .as_array()
        .is_some_and(|operations| operations
            .iter()
            .all(|operation| operation != "read-live" && operation != "publish-release")));
    let reader_openapi = send(
        &app,
        Method::GET,
        "/openapi.json?accessProfile=reader",
        Some(reader.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(reader_openapi.status(), StatusCode::OK);
    let reader_openapi = body_json(reader_openapi).await;
    assert!(reader_openapi["paths"]
        .get("/v1/statistics/records-by-category:live")
        .is_none());
    assert!(reader_openapi["paths"]
        .get("/v1/statistics/records-by-category/releases")
        .is_some());
    assert!(reader_openapi["paths"]
        ["/v1/statistics/records-by-category/releases/{period}/versions"]
        .get("post")
        .is_none());
    let neither = send(
        &app,
        Method::GET,
        "/v1/registry?accessProfile=seed",
        Some(claims("seed", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(neither.status(), StatusCode::NOT_FOUND);
    let reader_entity = send(
        &app,
        Method::GET,
        "/v1/records/records?accessProfile=reader",
        Some(reader.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(reader_entity.status(), StatusCode::FORBIDDEN);
    let reader_live = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category:live?accessProfile=reader",
        Some(reader.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(reader_live.status(), StatusCode::FORBIDDEN);
    for uri in [
        "/v1/statistics/records-by-category:live?accessProfile=reader&unknown=value",
        "/v1/statistics/records-by-category:live?accessProfile=reader&from=2026-01&from=2026-02",
    ] {
        let concealed = send(
            &app,
            Method::GET,
            uri,
            Some(reader.clone()),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(concealed.status(), StatusCode::FORBIDDEN);
    }

    let publisher = claims("publisher", false);
    let unended = publish(&app, &current_period, "unended", "final", publisher.clone()).await;
    assert_eq!(unended.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body_json(unended).await["refusalCode"], "period-not-ended");

    let before_first_publish =
        publish(&app, "2024-12", "before-first", "final", publisher.clone()).await;
    assert_eq!(
        before_first_publish.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        body_json(before_first_publish).await["refusalCode"],
        "before-first-period"
    );
    let missing_key = send(
        &app,
        Method::POST,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}/versions?accessProfile=publisher"
        ),
        Some(publisher.clone()),
        &[("content-type", "application/json")],
        serde_json::to_vec(&json!({"status":"final"})).expect("publish body serializes"),
    )
    .await;
    assert_problem(
        "publish missing idempotency key",
        missing_key,
        (
            StatusCode::BAD_REQUEST,
            "request.invalid",
            Some("Idempotency-Key"),
        ),
        &[],
    )
    .await;
    assert_statistical_body_refusals(
        &database,
        &app,
        &format!("/v1/statistics/records-by-category/releases/{prior_period}/versions"),
        "statistics.records-by-category.publish-release",
        ("status", "final"),
        Some("release-one"),
    )
    .await;
    assert_eq!(
        release_row_count(&database, "registry_statistical_release_versions").await,
        0
    );

    let first = publish(
        &app,
        &prior_period,
        "release-one",
        "provisional",
        publisher.clone(),
    )
    .await;
    assert_eq!(
        first.status(),
        StatusCode::CREATED,
        "publication trace: {:?}",
        trace.lock().expect("trace lock")
    );
    assert!(first.headers().contains_key("repr-digest"));
    let first_bytes = body_bytes(first).await;
    let first_header: Value = serde_json::from_slice(&first_bytes).expect("header is JSON");
    assert_eq!(first_header["version"], 1);
    assert_eq!(first_header["status"], "provisional");
    let listing = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category/releases?accessProfile=reader",
        Some(reader.clone()),
        &[("accept", "text/csv;q=1,application/json;q=0.5")],
        Vec::new(),
    )
    .await;
    assert_eq!(listing.status(), StatusCode::OK);
    assert_eq!(listing.headers()["content-type"], "application/json");
    assert!(body_json(listing).await["items"].is_array());
    let stored = database.admin.query_one(
        "SELECT h.content_digest, c.document FROM registry_internal.registry_statistical_release_versions h JOIN registry_internal.registry_statistical_release_contents c USING (dataset_id, period_code, release_version) WHERE h.dataset_id = 'records-by-category' AND h.period_code = $1 AND h.release_version = 1",
        &[&prior_period],
    ).await.expect("published canonical bytes are stored");
    let stored_digest: String = stored.get(0);
    let stored_bytes: Vec<u8> = stored.get(1);
    use sha2::{Digest, Sha256};
    assert_eq!(
        stored_digest,
        format!(
            "sha256:{}",
            Sha256::digest(&stored_bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    );
    assert_eq!(first_header["contentDigest"], stored_digest);
    // The store holds the suppressed and rounded cells, never the exact counts.
    let disclosed_cells = json!([
        ["a", 5, "rounded"],
        ["b", null, "suppressed"],
        ["_T", 5, "rounded"]
    ]);
    let stored_document: Value =
        serde_json::from_slice(&stored_bytes).expect("stored release is JSON");
    assert_eq!(
        category_cells(&stored_document, &prior_period),
        disclosed_cells
    );
    assert_eq!(statistics_tables::all_cells(&stored_document).len(), 3);
    let stored_text = std::str::from_utf8(&stored_bytes).expect("stored release is UTF-8");
    for exact_count in [6, 1, 7] {
        assert!(
            !stored_text.contains(&format!("\"value\":{exact_count}")),
            "the stored release retains the exact count {exact_count}"
        );
    }
    let exact = send(&app, Method::GET,
        &format!("/v1/statistics/records-by-category/releases/{prior_period}/versions/1?accessProfile=reader"),
        Some(reader.clone()), &[], Vec::new()).await;
    assert_eq!(exact.status(), StatusCode::OK);
    use base64::Engine as _;
    assert_eq!(
        exact.headers()["repr-digest"],
        format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&stored_bytes))
        )
    );
    assert_eq!(body_bytes(exact).await, stored_bytes);

    let replay = publish(
        &app,
        &prior_period,
        "release-one",
        "provisional",
        publisher.clone(),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::CREATED);
    assert_eq!(body_bytes(replay).await, first_bytes);
    let conflict = publish(
        &app,
        &prior_period,
        "release-one",
        "final",
        publisher.clone(),
    )
    .await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    for profile in ["analyst", "publisher"] {
        for uri in [
            "/v1/statistics/records-by-category/releases".to_owned(),
            format!(
                "/v1/statistics/records-by-category/releases:series?from={prior_period}&to={prior_period}"
            ),
            format!("/v1/statistics/records-by-category/releases/{prior_period}"),
            format!("/v1/statistics/records-by-category/releases/{prior_period}/versions/1"),
        ] {
            let visible = send(
                &app,
                Method::GET,
                &format!(
                    "{uri}{}accessProfile={profile}",
                    if uri.contains('?') { "&" } else { "?" }
                ),
                Some(claims(profile, profile == "analyst")),
                &[],
                Vec::new(),
            )
            .await;
            assert_eq!(visible.status(), StatusCode::OK, "{profile} {uri}");
        }
    }

    let latest = send(
        &app,
        Method::GET,
        &format!("/v1/statistics/records-by-category/releases/{prior_period}?accessProfile=reader"),
        Some(reader.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(latest.status(), StatusCode::OK);
    let latest_json = body_json(latest).await;
    assert_eq!(latest_json["release"]["version"], 1);
    assert!(latest_json.get("live").is_none());
    assert!(latest_json.get("disclosure").is_some());
    assert_eq!(category_cells(&latest_json, &prior_period), disclosed_cells);
    assert_eq!(statistics_tables::all_cells(&latest_json).len(), 3);

    let unmatched_accept = send(
        &app,
        Method::GET,
        &format!("/v1/statistics/records-by-category/releases/{prior_period}?accessProfile=reader"),
        Some(reader.clone()),
        &[("accept", "application/xml")],
        Vec::new(),
    )
    .await;
    assert_eq!(unmatched_accept.status(), StatusCode::OK);
    assert_eq!(
        unmatched_accept.headers()["content-type"],
        "application/json"
    );

    let csv = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}?accessProfile=reader&table=category"
        ),
        Some(reader.clone()),
        &[("accept", "text/csv")],
        Vec::new(),
    )
    .await;
    assert_eq!(csv.status(), StatusCode::OK);
    assert_eq!(csv.headers()["content-type"], "text/csv; charset=utf-8");
    let csv_text = String::from_utf8(body_bytes(csv).await).expect("CSV is UTF-8");
    assert!(csv_text.starts_with("period,periodStart,periodEnd,category,measure,value,status\r\n"));
    assert!(!csv_text.contains("_T"), "{csv_text}");

    let unauthorized_publish = publish(
        &app,
        &prior_period,
        "reader-cannot-publish",
        "final",
        reader.clone(),
    )
    .await;
    assert_eq!(unauthorized_publish.status(), StatusCode::FORBIDDEN);

    assert_statistical_body_refusals(
        &database,
        &app,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}/versions/1/withdrawal"
        ),
        "statistics.records-by-category.withdraw-release",
        ("reason", "source-data-error"),
        Some("withdraw-one"),
    )
    .await;
    assert_eq!(
        release_row_count(&database, "registry_statistical_release_withdrawals").await,
        0
    );
    let still_present = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}/versions/1?accessProfile=reader"
        ),
        Some(reader.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(still_present.status(), StatusCode::OK);

    let withdrawn = withdraw(&app, &prior_period, 1, "withdraw-one", publisher.clone()).await;
    assert_eq!(withdrawn.status(), StatusCode::OK);
    let withdrawal_header = body_json(withdrawn).await;
    assert_eq!(
        withdrawal_header["withdrawal"]["reason"],
        "source-data-error"
    );
    assert!(
        withdrawal_header.get("contentDigest").is_none(),
        "a withdrawn header carries no digest of the deleted cells: {withdrawal_header}"
    );
    let withdrawal_replay =
        withdraw(&app, &prior_period, 1, "withdraw-one", publisher.clone()).await;
    assert_eq!(withdrawal_replay.status(), StatusCode::OK);
    assert_eq!(body_json(withdrawal_replay).await, withdrawal_header);

    let explicit_withdrawn = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}/versions/1?accessProfile=reader"
        ),
        Some(reader.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(explicit_withdrawn.status(), StatusCode::GONE);
    assert_eq!(
        body_json(explicit_withdrawn).await["reasonCode"],
        "source-data-error"
    );

    let no_latest = send(
        &app,
        Method::GET,
        &format!("/v1/statistics/records-by-category/releases/{prior_period}?accessProfile=reader"),
        Some(reader.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(no_latest.status(), StatusCode::NOT_FOUND);

    let second = publish(
        &app,
        &prior_period,
        "release-two",
        "final",
        publisher.clone(),
    )
    .await;
    assert_eq!(second.status(), StatusCode::CREATED);
    assert_eq!(body_json(second).await["version"], 2);
    insert_other_definition_release(&database, &prior_period, 2, 3).await;
    let blocked_by_earlier_series = publish(
        &app,
        &prior_period,
        "release-four-blocked",
        "final",
        publisher.clone(),
    )
    .await;
    assert_eq!(
        blocked_by_earlier_series.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        body_json(blocked_by_earlier_series).await["refusalCode"],
        "period-served-by-earlier-series"
    );
    let withdraw_other = withdraw(
        &app,
        &prior_period,
        3,
        "withdraw-other-definition",
        publisher.clone(),
    )
    .await;
    assert_eq!(withdraw_other.status(), StatusCode::OK);
    let fourth = publish(
        &app,
        &prior_period,
        "release-four",
        "final",
        publisher.clone(),
    )
    .await;
    assert_eq!(fourth.status(), StatusCode::CREATED);
    assert_eq!(body_json(fourth).await["version"], 4);
    let provisional_after_final = publish(
        &app,
        &prior_period,
        "late-provisional",
        "provisional",
        publisher.clone(),
    )
    .await;
    assert_eq!(
        provisional_after_final.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        body_json(provisional_after_final).await["refusalCode"],
        "provisional-after-final"
    );

    let series = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases:series?accessProfile=reader&from={prior_period}&to={prior_period}&status=final"
        ),
        Some(reader.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(series.status(), StatusCode::OK);
    let series = body_json(series).await;
    assert_eq!(series["periods"][0]["version"]["version"], 4);

    const CATALOGUE: &str = "/v1/statistics/records-by-category/releases";
    for (query, field_path) in [
        ("$top=1", "query"),
        ("$skiptoken=x", "query"),
        ("$top=1&$skiptoken=x", "query"),
        ("limit=1&$skiptoken=x", "query"),
        ("$top=1&cursor=x", "query"),
        ("limit=1&cursor=x&%24top=1", "query"),
        ("limit=1&cursor=x&%24skiptoken=x", "query"),
        ("limit=1&%6cimit=1", "limit"),
        ("cursor=x&cursor=y", "cursor"),
        ("limit=", "limit"),
        ("cursor=", "cursor"),
        ("limit=%GG", "query"),
        ("limit=0", "limit"),
        ("limit=101", "limit"),
        ("limit=01", "limit"),
        ("limit=+1", "limit"),
        ("limit=1.0", "limit"),
        ("limit=one", "limit"),
    ] {
        let response = send(
            &app,
            Method::GET,
            &format!("{CATALOGUE}?accessProfile=reader&{query}"),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "query.invalid", "{query}");
        assert_eq!(problem["fieldPath"], field_path, "{query}");
    }

    for query in ["limit=1", "cursor=x"] {
        let response = send(
            &app,
            Method::GET,
            &format!("{CATALOGUE}:series?accessProfile=reader&{query}"),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(response).await["code"], "query.invalid");
    }

    let releases = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category/releases?accessProfile=reader&limit=1",
        Some(reader),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(releases.status(), StatusCode::OK);
    let releases = body_json(releases).await;
    assert_eq!(
        releases["items"].as_array().expect("release items").len(),
        1
    );
    assert_eq!(releases["items"][0]["version"], 4);
    assert_eq!(releases["pageInfo"]["hasMore"], true);
    let mut cursor = releases["pageInfo"]["nextCursor"]
        .as_str()
        .expect("first page has a continuation")
        .to_owned();

    for query in [
        format!("cursor={cursor}"),
        format!("cursor={cursor}&limit=2"),
        "cursor=invalid&limit=1".to_owned(),
    ] {
        let response = send(
            &app,
            Method::GET,
            &format!("{CATALOGUE}?accessProfile=reader&{query}"),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(response).await["code"], "query.cursor-invalid");
    }
    for (path, profile, status, code) in [
        (
            CATALOGUE,
            "missing-profile",
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
        (
            "/v1/statistics/unknown/releases",
            "reader",
            StatusCode::NOT_FOUND,
            "resource.not-found",
        ),
    ] {
        let response = send(
            &app,
            Method::GET,
            &format!("{path}?accessProfile={profile}&cursor=invalid"),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(response.status(), status);
        assert_eq!(body_json(response).await["code"], code);
    }

    let inserted_before_cursor = publish(
        &app,
        &prior_period,
        "release-after-first-page",
        "final",
        publisher.clone(),
    )
    .await;
    assert_eq!(inserted_before_cursor.status(), StatusCode::CREATED);
    assert_eq!(body_json(inserted_before_cursor).await["version"], 5);

    let mut existing_after_first_page = Vec::new();
    for expected_version in [2, 1] {
        let query = if expected_version == 2 {
            format!("cursor={cursor}&limit=1")
        } else {
            format!("limit=1&cursor={cursor}")
        };
        let page = send(
            &app,
            Method::GET,
            &format!("{CATALOGUE}?accessProfile=reader&{query}"),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(page.status(), StatusCode::OK);
        let page = body_json(page).await;
        let version = page["items"][0]["version"]
            .as_u64()
            .expect("continued page has a release version");
        assert_eq!(version, expected_version);
        existing_after_first_page.push(version);
        if expected_version == 2 {
            assert_eq!(page["pageInfo"]["hasMore"], true);
            cursor = page["pageInfo"]["nextCursor"]
                .as_str()
                .expect("the middle page has a continuation")
                .to_owned();
        } else {
            assert_eq!(page["pageInfo"]["hasMore"], false);
            assert_eq!(page["pageInfo"].get("nextCursor"), Some(&Value::Null));
        }
    }
    assert_eq!(existing_after_first_page, [2, 1]);

    let all_releases = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category/releases?accessProfile=reader&limit=10",
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(all_releases.status(), StatusCode::OK);
    let all_releases = body_json(all_releases).await;
    let visible_versions = all_releases["items"]
        .as_array()
        .expect("release items")
        .iter()
        .map(|item| item["version"].as_u64().expect("release version"))
        .collect::<BTreeSet<_>>();
    assert_eq!(visible_versions, BTreeSet::from([1, 2, 4, 5]));
    for item in all_releases["items"].as_array().expect("release items") {
        let withdrawn = item.get("withdrawal").is_some();
        assert_eq!(item["version"] == 1, withdrawn);
        assert_eq!(
            item.get("contentDigest").is_none(),
            withdrawn,
            "only a withdrawn header omits the content digest: {item}"
        );
    }

    let withdraw_inserted = withdraw(
        &app,
        &prior_period,
        5,
        "withdraw-inserted-page-release",
        publisher.clone(),
    )
    .await;
    assert_eq!(withdraw_inserted.status(), StatusCode::OK);

    let concurrent_period_date = prior_date
        .with_day(1)
        .expect("prior month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("second prior month exists");
    let concurrent_period = month_code(concurrent_period_date);
    let (concurrent_a, concurrent_b) = tokio::join!(
        publish(
            &app,
            &concurrent_period,
            "concurrent-a",
            "final",
            publisher.clone()
        ),
        publish(
            &app,
            &concurrent_period,
            "concurrent-b",
            "final",
            publisher.clone()
        )
    );
    assert_eq!(concurrent_a.status(), StatusCode::CREATED);
    assert_eq!(concurrent_b.status(), StatusCode::CREATED);
    let concurrent_versions = BTreeSet::from([
        body_json(concurrent_a).await["version"]
            .as_u64()
            .expect("concurrent version"),
        body_json(concurrent_b).await["version"]
            .as_u64()
            .expect("concurrent version"),
    ]);
    assert_eq!(concurrent_versions, BTreeSet::from([1, 2]));

    let same_key_date = concurrent_period_date
        .with_day(1)
        .expect("second prior month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("third prior month exists");
    let same_key_period = month_code(same_key_date);
    let (same_key_a, same_key_b) = tokio::join!(
        publish(
            &app,
            &same_key_period,
            "same-key-race",
            "final",
            publisher.clone()
        ),
        publish(
            &app,
            &same_key_period,
            "same-key-race",
            "final",
            publisher.clone()
        )
    );
    assert_eq!(same_key_a.status(), StatusCode::CREATED);
    assert_eq!(same_key_b.status(), StatusCode::CREATED);
    assert_eq!(body_bytes(same_key_a).await, body_bytes(same_key_b).await);
    let same_key_versions: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_statistical_release_versions
              WHERE dataset_id = 'records-by-category' AND period_code = $1",
            &[&same_key_period],
        )
        .await
        .expect("same-key release count reads")
        .get(0);
    assert_eq!(same_key_versions, 1);

    let (withdraw_a, withdraw_b) = tokio::join!(
        withdraw(
            &app,
            &concurrent_period,
            2,
            "concurrent-withdraw-a",
            publisher.clone()
        ),
        withdraw(
            &app,
            &concurrent_period,
            2,
            "concurrent-withdraw-b",
            publisher.clone()
        )
    );
    let withdrawal_statuses = BTreeSet::from([withdraw_a.status(), withdraw_b.status()]);
    assert_eq!(
        withdrawal_statuses,
        BTreeSet::from([StatusCode::OK, StatusCode::UNPROCESSABLE_ENTITY])
    );

    let withdraw_current_definition = withdraw(
        &app,
        &prior_period,
        4,
        "withdraw-current-definition",
        publisher.clone(),
    )
    .await;
    assert_eq!(withdraw_current_definition.status(), StatusCode::OK);
    let previous_final = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases:series?accessProfile=reader&from={prior_period}&to={prior_period}&status=final"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(previous_final.status(), StatusCode::OK);
    assert_eq!(
        body_json(previous_final).await["periods"][0]["version"]["version"],
        2
    );

    let stored_before_erasure = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}/versions/2?accessProfile=reader"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(stored_before_erasure.status(), StatusCode::OK);
    let stored_before_erasure = body_bytes(stored_before_erasure).await;
    let entity = &compiled.entities()["record"];
    database
        .admin
        .execute(
            &format!(
                "DELETE FROM registry_data.{} WHERE record_id = $1::text::uuid",
                quote_identifier(&entity.physical_table)
            ),
            &[&"00000000-0000-4000-8000-000000000001"],
        )
        .await
        .expect("fixture erases one current unit");
    let live_after_erasure = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=analyst&from={current_period}&to={current_period}"
        ),
        Some(analyst),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(live_after_erasure.status(), StatusCode::OK);
    assert_eq!(
        total_cell(&body_json(live_after_erasure).await, &current_period),
        2
    );
    let stored_after_erasure = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}/versions/2?accessProfile=reader"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(stored_after_erasure.status(), StatusCode::OK);
    assert_eq!(
        body_bytes(stored_after_erasure).await,
        stored_before_erasure
    );
    let subject_access_log_entries: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_subject_access_log",
            &[],
        )
        .await
        .expect("subject access log count reads")
        .get(0);
    assert_eq!(
        subject_access_log_entries, 1,
        "only the earlier entity row response is logged; statistics add no per-subject entries"
    );

    let audit_failure_date = same_key_date
        .with_day(1)
        .expect("third prior month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("fourth prior month exists");
    let audit_failure_period = month_code(audit_failure_date);
    database.assert_every_audit_request_answered_once();
    let audit_before_failure = database.audit_records();
    let committed_release = audit_before_failure
        .iter()
        .find(|record| {
            record["operationId"] == "statistics.records-by-category.publish-release"
                && record["outcome"] == "committed"
        })
        .expect("publication writes a terminal audit record");
    assert_eq!(committed_release["resultCount"], 3);
    assert!(committed_release["contentDigest"].is_string());
    assert!(committed_release.get("cells").is_none());
    database
        .audit_capture()
        .fail_on(registry_breg::audit::AUDIT_SCHEMA, "terminal");
    let failed_terminal = publish(
        &app,
        &audit_failure_period,
        "audit-failure",
        "final",
        publisher.clone(),
    )
    .await;
    assert_eq!(failed_terminal.status(), StatusCode::SERVICE_UNAVAILABLE);
    database.audit_capture().restore();
    let recovered_audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x72; 32].into())
            .expect("audit profile is keyed"),
    );
    let recovered_app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        recovered_audit,
        trace,
        None,
    );
    let replay_after_audit_failure = publish(
        &recovered_app,
        &audit_failure_period,
        "audit-failure",
        "final",
        publisher,
    )
    .await;
    assert_eq!(replay_after_audit_failure.status(), StatusCode::CREATED);
    assert_eq!(body_json(replay_after_audit_failure).await["version"], 1);

    let audit_entries = database.audit_entries();
    assert!(audit_entries.iter().any(|entry| {
        entry["record"]["operationId"] == "statistics.records-by-category.publish-release"
            && entry["record"]["outcome"] == "replayed"
    }));
    let terminal_records = database.audit_records();
    for (operation, outcome, result_count) in [
        ("read-live", "returned", 3),
        ("read-released-series", "returned", 3),
        ("read-release-version", "returned", 3),
        ("list-releases", "returned", 0),
        ("publish-release", "committed", 3),
        ("withdraw-release", "committed", 0),
    ] {
        assert!(
            terminal_records.iter().any(|record| {
                record["operationId"] == format!("statistics.records-by-category.{operation}")
                    && record["outcome"] == outcome
                    && record["resultCount"] == result_count
                    && record.get("cells").is_none()
            }),
            "missing value-free terminal audit count for {operation}"
        );
    }
    for record in terminal_records.iter().filter(|record| {
        record["operationId"] == "statistics.records-by-category.withdraw-release"
            && record["phase"] == "terminal"
    }) {
        assert!(
            record.get("contentDigest").is_none(),
            "a withdrawal journals no digest of the deleted cells: {record}"
        );
    }
    let allowed_summary_keys = BTreeSet::from([
        "phase",
        "outcome",
        "method",
        "operationId",
        "requestId",
        "traceId",
        "activationId",
        "purposePresent",
        "selectedAccessProfile",
        "authorization",
        "entityId",
        "principalReference",
        "resultCount",
        "statisticalDatasetReference",
        "periodReference",
        "version",
        "status",
        "contentDigest",
        "queryReference",
        "rowBoundaryReference",
    ]);
    for record in terminal_records.iter().filter(|record| {
        record["phase"] == "terminal"
            && record["operationId"]
                .as_str()
                .is_some_and(|id| id.starts_with("statistics."))
    }) {
        assert!(
            record
                .as_object()
                .unwrap()
                .keys()
                .all(|key| allowed_summary_keys.contains(key.as_str())),
            "statistical audit summaries contain only references and lifecycle metadata: {record}"
        );
    }
    let audit_text = serde_json::to_string(&audit_entries).expect("audit serializes");
    assert!(!audit_text.contains(PRINCIPAL_CANARY));

    // The catalogue reads headers independently of the released documents.
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_versions
             (dataset_id, period_code, release_version, release_status,
              history_head_position, snapshot_reference, computed_at,
              package_digest, definition_digest, content_digest)
         SELECT dataset_id, period_code, version, release_status,
                history_head_position, snapshot_reference, computed_at,
                package_digest, definition_digest, content_digest
           FROM registry_internal.registry_statistical_release_versions
           CROSS JOIN generate_series(6, 103) AS version
          WHERE dataset_id = 'records-by-category' AND period_code = $1
            AND release_version = 5",
            &[&prior_period],
        )
        .await
        .expect("fixture inserts 98 catalogue headers");

    for (size, expected_len) in [("", 50), ("&limit=100", 100)] {
        let response = send(
            &recovered_app,
            Method::GET,
            &format!("{CATALOGUE}?accessProfile=reader{size}"),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let page = body_json(response).await;
        let items = page["items"].as_array().expect("release headers");
        assert_eq!(items.len(), expected_len);
        assert_eq!(items[0]["version"], 103);
        assert_eq!(page["pageInfo"]["hasMore"], true);
        let token = page["pageInfo"]["nextCursor"]
            .as_str()
            .expect("continuation");
        if size.is_empty() {
            for size in ["", "&limit=50"] {
                let response = send(
                    &recovered_app,
                    Method::GET,
                    &format!("{CATALOGUE}?accessProfile=reader&cursor={token}{size}"),
                    Some(claims("reader", false)),
                    &[],
                    Vec::new(),
                )
                .await;
                assert_eq!(response.status(), StatusCode::OK);
                let page = body_json(response).await;
                assert_eq!(page["items"].as_array().expect("release headers").len(), 50);
                assert_eq!(page["items"][0]["version"], 53);
                assert_eq!(page["pageInfo"]["hasMore"], true);
                assert!(page["pageInfo"]["nextCursor"].is_string());
            }
        }
    }
    database.cleanup().await;
}

/// A HEAD request to a statistical read is refused down the same concealed
/// path as any other method the route does not accept: it is journaled as a
/// HEAD refusal under the fixed unknown-route identity, never as a GET read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_on_statistical_reads_is_refused_and_journaled_as_head() {
    let database = TestDatabase::create(2).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-head-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();

    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let trace = Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x73; 32].into())
                .expect("audit profile is keyed"),
        ),
        trace.clone(),
        None,
    );
    let period = month_code(Utc::now().date_naive());
    let reads = [
        (
            format!(
                "/v1/statistics/records-by-category:live?accessProfile=analyst&from={period}&to={period}"
            ),
            claims("analyst", true),
        ),
        (
            "/v1/statistics/records-by-category/releases?accessProfile=reader".to_owned(),
            claims("reader", false),
        ),
        (
            format!(
                "/v1/statistics/records-by-category/releases:series?accessProfile=reader&from={period}&to={period}"
            ),
            claims("reader", false),
        ),
        (
            format!("/v1/statistics/records-by-category/releases/{period}?accessProfile=reader"),
            claims("reader", false),
        ),
        (
            format!(
                "/v1/statistics/records-by-category/releases/{period}/versions/1?accessProfile=reader"
            ),
            claims("reader", false),
        ),
    ];
    for (uri, caller) in &reads {
        let before = database.audit_records().len();
        let head = send(
            &app,
            Method::HEAD,
            uri,
            Some(caller.clone()),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(head.status(), StatusCode::NOT_FOUND, "{uri}");
        let records = database.audit_records();
        assert_eq!(records.len(), before + 1, "{uri} journals one refusal");
        let refusal = &records[before];
        assert_eq!(refusal["phase"], "refusal", "{uri}");
        assert_eq!(refusal["method"], "HEAD", "{uri}");
        assert_eq!(refusal["operationId"], "statistics.unknown", "{uri}");
    }
    assert!(
        trace.lock().unwrap().is_empty(),
        "a refused HEAD performs no statistical work"
    );

    let (live, analyst) = &reads[0];
    let before = database.audit_records().len();
    let served = send(
        &app,
        Method::GET,
        live,
        Some(analyst.clone()),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(
        served.status(),
        StatusCode::OK,
        "the same read is served to GET"
    );
    let records = database.audit_records();
    assert!(
        records[before..]
            .iter()
            .all(|record| record["method"] == "GET"),
        "a served read is journaled under the method the caller sent"
    );
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publication_rejects_a_snapshot_older_than_the_locked_release_head() {
    let database = TestDatabase::create(3).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-stale-head-1",
        },
    )
    .await
    .expect("runtime identity and empty history baseline initialize");
    migration_task.abort();

    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    seed_records(&pool, lock_key, &identity, &compiled, today, prior).await;
    let definition_digest = compiled.statistical_datasets()["records-by-category"]
        .definition_digest
        .clone();
    let pause = StatisticsPublishPause::default();
    let app = statistics_router(
        pool,
        compiled,
        identity.clone(),
        lock_key,
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x73; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Some(pause.clone()),
    );
    let period = month_code(prior);
    let request_app = app.clone();
    let request_period = period.clone();
    let attempt = tokio::spawn(async move {
        publish(
            &request_app,
            &request_period,
            "stale-head",
            "final",
            claims("publisher", false),
        )
        .await
    });
    pause.wait_until_reached().await;
    let content_digest = format!("sha256:{}", "0".repeat(64));
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_versions
                 (dataset_id, period_code, release_version, release_status,
                  history_head_position, snapshot_reference, computed_at,
                  package_digest, definition_digest, content_digest)
             SELECT 'records-by-category', $1, 1, 'final', 1,
                    snapshot_reference, transaction_timestamp(), $2, $3, $4
               FROM registry_internal.registry_revision_commits
              WHERE commit_position = 0",
            &[
                &period,
                &identity.package_digest,
                &definition_digest,
                &content_digest,
            ],
        )
        .await
        .expect("fixture installs a competing release based on a newer head");
    pause.resume();
    let response = attempt.await.expect("publication task joins");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let versions: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_statistical_release_versions
              WHERE dataset_id = 'records-by-category' AND period_code = $1",
            &[&period],
        )
        .await
        .expect("release count reads")
        .get(0);
    let idempotency: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_idempotency",
            &[],
        )
        .await
        .expect("idempotency count reads")
        .get(0);
    assert_eq!(versions, 1);
    assert_eq!(idempotency, 0);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provisional_persisting_after_final_is_refused() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-provisional-race-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x74; 32].into())
            .expect("audit profile is keyed"),
    );
    let pause = StatisticsPublishPause::default();
    let paused = statistics_router(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        audit.clone(),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Some(pause.clone()),
    );
    let unpaused = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        audit,
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let period = month_code(prior);
    let provisional_app = paused.clone();
    let provisional_period = period.clone();
    let provisional = tokio::spawn(async move {
        publish(
            &provisional_app,
            &provisional_period,
            "provisional-race",
            "provisional",
            claims("publisher", false),
        )
        .await
    });
    pause.wait_until_reached().await;
    let final_response = publish(
        &unpaused,
        &period,
        "final-race",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(final_response.status(), StatusCode::CREATED);
    assert_eq!(body_json(final_response).await["version"], 1);
    pause.resume();
    let provisional_response = provisional.await.expect("provisional task joins");
    assert_eq!(
        provisional_response.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        body_json(provisional_response).await["refusalCode"],
        "provisional-after-final"
    );
    let versions = database
        .admin
        .query(
            "SELECT release_version, release_status
               FROM registry_internal.registry_statistical_release_versions
              WHERE dataset_id = 'records-by-category' AND period_code = $1",
            &[&period],
        )
        .await
        .expect("release versions read");
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].get::<_, i64>(0), 1);
    assert_eq!(versions[0].get::<_, String>(1), "final");
    let same_key_date = prior
        .with_day(1)
        .expect("prior month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("second prior month exists");
    let same_key_period = month_code(same_key_date);
    let first_app = paused.clone();
    let first_period = same_key_period.clone();
    let first = tokio::spawn(async move {
        publish(
            &first_app,
            &first_period,
            "ordered-same-key",
            "final",
            claims("publisher", false),
        )
        .await
    });
    pause.wait_until_reached().await;
    let second = publish(
        &unpaused,
        &same_key_period,
        "ordered-same-key",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(second.status(), StatusCode::CREATED);
    let second = body_bytes(second).await;
    pause.resume();
    let first = first.await.expect("first same-key task joins");
    assert_eq!(first.status(), StatusCode::CREATED);
    assert_eq!(body_bytes(first).await, second);
    let same_key_versions: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_statistical_release_versions
              WHERE dataset_id = 'records-by-category' AND period_code = $1",
            &[&same_key_period],
        )
        .await
        .expect("same-key version count reads")
        .get(0);
    assert_eq!(same_key_versions, 1);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publication_replay_is_bound_to_the_active_package() {
    let database = TestDatabase::create(3).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-activation-binding-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x75; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let period = month_code(prior);
    let first = publish(
        &app,
        &period,
        "activation-bound-key",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(first.status(), StatusCode::CREATED);

    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET active_package_digest = $1,
                    active_activation_id = $2::text::uuid
              WHERE singleton",
            &[
                &format!("sha256:{}", "1".repeat(64)),
                &registry_breg::postgres::test_activation_id(
                    "package-statistics-activation-binding-2",
                ),
            ],
        )
        .await
        .expect("fixture activates a successor package");
    let replay = publish(
        &app,
        &period,
        "activation-bound-key",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(replay.status(), StatusCode::SERVICE_UNAVAILABLE);
    let version_count: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_statistical_release_versions",
            &[],
        )
        .await
        .expect("release count reads")
        .get(0);
    assert_eq!(version_count, 1);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activation_between_compute_and_persist_is_a_version_conflict_without_writes() {
    let database = TestDatabase::create(3).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-persist-activation-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pause = StatisticsPublishPause::default();
    let app = statistics_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x79; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Some(pause.clone()),
    );
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let period = month_code(prior);
    let unavailable_app = app.clone();
    let unavailable_period = period.clone();
    let unavailable_task = tokio::spawn(async move {
        publish(
            &unavailable_app,
            &unavailable_period,
            "persist-maintenance",
            "final",
            claims("publisher", false),
        )
        .await
    });
    pause.wait_until_reached().await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET maintenance_status = 'failed',
                    maintenance_target_package_digest = $1
              WHERE singleton",
            &[&format!("sha256:{}", "3".repeat(64))],
        )
        .await
        .expect("fixture puts the same activation into unavailable maintenance state");
    pause.resume();
    let unavailable_response = unavailable_task.await.expect("publication task joins");
    assert_eq!(
        unavailable_response.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET maintenance_status = 'ready',
                    maintenance_target_package_digest = NULL
              WHERE singleton",
            &[],
        )
        .await
        .expect("fixture restores the active package to ready");
    let request_app = app.clone();
    let request_period = period.clone();
    let publish_task = tokio::spawn(async move {
        publish(
            &request_app,
            &request_period,
            "persist-activation",
            "final",
            claims("publisher", false),
        )
        .await
    });
    pause.wait_until_reached().await;
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET active_package_digest = $1,
                    active_activation_id = $2::text::uuid
              WHERE singleton",
            &[
                &format!("sha256:{}", "2".repeat(64)),
                &registry_breg::postgres::test_activation_id(
                    "package-statistics-persist-activation-2",
                ),
            ],
        )
        .await
        .expect("fixture activates a successor between compute and persist");
    pause.resume();
    let response = publish_task.await.expect("publication task joins");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let stale_read = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category/releases?accessProfile=reader",
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(stale_read.status(), StatusCode::SERVICE_UNAVAILABLE);
    let persisted: i64 = database
        .admin
        .query_one(
            "SELECT
                (SELECT count(*) FROM registry_internal.registry_statistical_release_versions)
              + (SELECT count(*) FROM registry_internal.registry_statistical_release_contents)
              + (SELECT count(*) FROM registry_internal.registry_idempotency)",
            &[],
        )
        .await
        .expect("persisted result count reads")
        .get(0);
    assert_eq!(persisted, 0);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publication_statement_timeout_reserves_the_terminal_audit_before_outer_cancellation() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-outer-timeout-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let table = compiled.entities()["record"].physical_table.clone();
    let app = registry_breg::startup::with_request_timeout_for_test(
        statistics_router(
            database.runtime_config.build_pool().expect("pool builds"),
            compiled,
            identity,
            RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
            database.audit(
                AuditProfile::production_from_secret_bytes(vec![0x7e; 32].into())
                    .expect("audit profile is keyed"),
            ),
            Arc::new(std::sync::Mutex::new(Vec::new())),
            None,
        ),
        Duration::from_secs(2),
    );
    let (mut blocker, blocker_task) = database.connect_migration().await;
    let blocker_transaction = blocker.transaction().await.expect("blocker begins");
    blocker_transaction
        .batch_execute(&format!(
            "LOCK TABLE registry_data.{} IN ACCESS EXCLUSIVE MODE",
            quote_identifier(&table)
        ))
        .await
        .expect("source read is deterministically blocked");
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .unwrap()
        .checked_sub_days(Days::new(1))
        .unwrap();
    let response = publish(
        &app,
        &month_code(prior),
        "outer-timeout-publish",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    let records = database.audit_records();
    assert_eq!(records.len(), 2, "one attempt has one terminal response");
    assert_eq!(records[0]["phase"], "attempt");
    assert_eq!(records[1]["phase"], "terminal");
    assert_eq!(records[1]["outcome"], "refused");
    assert_eq!(records[0]["requestId"], records[1]["requestId"]);
    assert_eq!(
        records[1]["operationId"],
        "statistics.records-by-category.publish-release"
    );
    for table in [
        "registry_statistical_release_versions",
        "registry_statistical_release_contents",
        "registry_idempotency",
    ] {
        let count: i64 = database
            .admin
            .query_one(
                &format!("SELECT count(*) FROM registry_internal.{table}"),
                &[],
            )
            .await
            .expect("protected effects read")
            .get(0);
        assert_eq!(count, 0, "a timed-out publication creates no {table} row");
    }
    blocker_transaction
        .rollback()
        .await
        .expect("blocker releases");
    blocker_task.abort();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idempotency_lock_cancellation_is_a_timeout_for_publish_and_withdrawal() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-idempotency-timeout-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let app = statistics_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x7a; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let period = month_code(prior);
    let published = publish(
        &app,
        &period,
        "deadline-publish",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let withdrawn = withdraw(
        &app,
        &period,
        1,
        "deadline-withdraw",
        claims("publisher", false),
    )
    .await;
    assert_eq!(withdrawn.status(), StatusCode::OK);
    let rows = database
        .admin
        .query(
            "SELECT key_reference, response_status
               FROM registry_internal.registry_idempotency
              WHERE result_kind = 'release'",
            &[],
        )
        .await
        .expect("release idempotency references read");
    assert_eq!(rows.len(), 2);
    for row in rows {
        let key_reference = row.get::<_, String>(0);
        let response_status = row.get::<_, i16>(1);
        let (mut blocker, blocker_task) = database.connect_migration().await;
        let blocker_transaction = blocker
            .transaction()
            .await
            .expect("blocking transaction opens");
        blocker_transaction
            .execute(
                "SELECT pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))",
                &[&key_reference],
            )
            .await
            .expect("exact idempotency key lock is held");
        let (uri, key, body) = if response_status == 201 {
            (
                format!(
                    "/v1/statistics/records-by-category/releases/{period}/versions?accessProfile=publisher"
                ),
                "deadline-publish",
                json!({"status":"final"}),
            )
        } else {
            assert_eq!(response_status, 200);
            (
                format!(
                    "/v1/statistics/records-by-category/releases/{period}/versions/1/withdrawal?accessProfile=publisher"
                ),
                "deadline-withdraw",
                json!({"reason":"source-data-error"}),
            )
        };
        let response = send_with_deadline(
            &app,
            Method::POST,
            &uri,
            Some(claims("publisher", false)),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", key),
            ],
            serde_json::to_vec(&body).expect("retry body serializes"),
            Some(tokio::time::Instant::now() + Duration::from_millis(50)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        blocker_transaction
            .rollback()
            .await
            .expect("blocking transaction rolls back");
        blocker_task.abort();
    }
    let versions: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_statistical_release_versions",
            &[],
        )
        .await
        .expect("release count reads")
        .get(0);
    assert_eq!(versions, 1);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_withdrawal_commits_while_the_first_is_paused_before_the_period_lock() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-withdrawal-race-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x7b; 32].into())
            .expect("audit profile is keyed"),
    );
    let pause = StatisticsWithdrawalPause::default();
    let paused = statistics_router_with_pauses(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        audit.clone(),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
        Some(pause.clone()),
    );
    let unpaused = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        audit,
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let period = month_code(prior);
    let release = publish(
        &unpaused,
        &period,
        "withdrawal-race-release",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(release.status(), StatusCode::CREATED);
    let first_app = paused.clone();
    let first_period = period.clone();
    let first = tokio::spawn(async move {
        withdraw(
            &first_app,
            &first_period,
            1,
            "withdrawal-race-first",
            claims("publisher", false),
        )
        .await
    });
    pause.wait_until_reached().await;
    let second = withdraw(
        &unpaused,
        &period,
        1,
        "withdrawal-race-second",
        claims("publisher", false),
    )
    .await;
    assert_eq!(second.status(), StatusCode::OK);
    pause.resume();
    let first = first.await.expect("first withdrawal task joins");
    assert_eq!(first.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body_json(first).await["refusalCode"], "already-withdrawn");
    let withdrawals: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_statistical_release_withdrawals",
            &[],
        )
        .await
        .expect("withdrawal count reads")
        .get(0);
    assert_eq!(withdrawals, 1);
    database.cleanup().await;
}

/// A publisher must be able to withdraw a release whatever definition is
/// active: a release that cannot be withdrawn keeps its content stored after
/// the owner has found it wrong or disclosive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withdrawal_reaches_a_release_stored_under_an_earlier_definition() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-earlier-definition-withdrawal-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x7b; 32].into())
            .expect("audit profile is keyed"),
    );
    let app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        audit,
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let period = month_code(prior);
    let release = publish(
        &app,
        &period,
        "earlier-definition-release",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(release.status(), StatusCode::CREATED);
    let active_definition = body_json(release).await["definitionDigest"].clone();
    insert_other_definition_release(&database, &period, 1, 2).await;
    let earlier_definition = format!("sha256:{}", "0".repeat(64));
    assert_ne!(active_definition, earlier_definition);

    let withdrawn = withdraw(
        &app,
        &period,
        2,
        "earlier-definition-withdrawal",
        claims("publisher", false),
    )
    .await;
    assert_eq!(withdrawn.status(), StatusCode::OK);
    let withdrawn = body_json(withdrawn).await;
    assert_eq!(withdrawn["version"], 2);
    assert_eq!(withdrawn["definitionDigest"], earlier_definition);
    assert_eq!(withdrawn["withdrawal"]["reason"], "source-data-error");
    assert!(withdrawn.get("contentDigest").is_none());

    let stored_content = database
        .admin
        .query(
            "SELECT release_version
               FROM registry_internal.registry_statistical_release_contents
              WHERE dataset_id = 'records-by-category' AND period_code = $1
              ORDER BY release_version",
            &[&period],
        )
        .await
        .expect("stored content reads")
        .iter()
        .map(|row| row.get::<_, i64>(0))
        .collect::<Vec<_>>();
    assert_eq!(
        stored_content,
        [1],
        "only the withdrawn release loses its content"
    );
    let headers: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_statistical_release_versions
              WHERE dataset_id = 'records-by-category' AND period_code = $1",
            &[&period],
        )
        .await
        .expect("release headers read")
        .get(0);
    assert_eq!(headers, 2, "a withdrawal keeps the header");

    let still_served = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{period}/versions/1?accessProfile=reader"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(still_served.status(), StatusCode::OK);

    // The same request sent again answers with the stored outcome.
    let retried = withdraw(
        &app,
        &period,
        2,
        "earlier-definition-withdrawal",
        claims("publisher", false),
    )
    .await;
    assert_eq!(retried.status(), StatusCode::OK);
    let retried = body_json(retried).await;
    assert_eq!(retried["version"], 2);
    assert_eq!(retried["definitionDigest"], earlier_definition);
    assert_eq!(retried["withdrawal"]["reason"], "source-data-error");

    let again = withdraw(
        &app,
        &period,
        2,
        "earlier-definition-withdrawal-again",
        claims("publisher", false),
    )
    .await;
    assert_eq!(again.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body_json(again).await["refusalCode"], "already-withdrawn");

    // An earlier definition can have had another granularity. Its releases
    // carry period codes the active definition does not use.
    for (table, columns, values) in [
        (
            "registry_statistical_release_versions",
            "dataset_id, period_code, release_version, release_status, history_head_position,
             snapshot_reference, computed_at, package_digest, definition_digest, content_digest",
            "dataset_id, '2020-Q1', release_version, release_status, history_head_position,
             snapshot_reference, computed_at, package_digest, definition_digest, content_digest",
        ),
        (
            "registry_statistical_release_contents",
            "dataset_id, period_code, release_version, document",
            "dataset_id, '2020-Q1', release_version, document",
        ),
    ] {
        database
            .admin
            .execute(
                &format!(
                    "INSERT INTO registry_internal.{table} ({columns})
                     SELECT {values} FROM registry_internal.{table}
                      WHERE dataset_id = 'records-by-category' AND period_code = $1
                        AND release_version = 1"
                ),
                &[&period],
            )
            .await
            .expect("fixture stores a release of a quarterly definition");
    }
    let quarterly = withdraw(
        &app,
        "2020-Q1",
        1,
        "other-granularity-withdrawal",
        claims("publisher", false),
    )
    .await;
    assert_eq!(quarterly.status(), StatusCode::OK);
    assert_eq!(body_json(quarterly).await["period"], "2020-Q1");
    database.cleanup().await;
}

/// A COMMIT that fails does not prove the release transaction rolled back, so
/// the attempt is answered `unfinished`, never refused: a lost acknowledgement
/// of a durable release or withdrawal must not leave a journal that says it
/// was refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_commit_failure_is_answered_unfinished_not_refused() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-commit-refused-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let app = statistics_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let period = month_code(prior);

    install_commit_fault(
        &database,
        "registry_statistical_release_versions",
        "RAISE EXCEPTION 'test refuses this release commit';",
    )
    .await;
    let publication = publish(
        &app,
        &period,
        "commit-refused-publish",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(publication.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(publication).await["code"], "source.unavailable");
    remove_commit_fault(&database, "registry_statistical_release_versions").await;
    assert_answered_unfinished(&database, "statistics.records-by-category.publish-release");
    assert_eq!(
        release_row_count(&database, "registry_statistical_release_versions").await,
        0,
        "the refused commit rolled back"
    );

    let published = publish(
        &app,
        &period,
        "commit-refused-release",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    install_commit_fault(
        &database,
        "registry_statistical_release_withdrawals",
        "RAISE EXCEPTION 'test refuses this withdrawal commit';",
    )
    .await;
    let withdrawal = withdraw(
        &app,
        &period,
        1,
        "commit-refused-withdrawal",
        claims("publisher", false),
    )
    .await;
    assert_eq!(withdrawal.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(withdrawal).await["code"], "source.unavailable");
    remove_commit_fault(&database, "registry_statistical_release_withdrawals").await;
    assert_answered_unfinished(&database, "statistics.records-by-category.withdraw-release");
    assert_eq!(
        release_row_count(&database, "registry_statistical_release_withdrawals").await,
        0,
        "the refused commit rolled back"
    );
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

/// A deadline that passes while COMMIT is in flight leaves the release or the
/// withdrawal durable although its caller is told nothing committed. Each
/// statement here stays inside the statement budget its transaction was given,
/// so the server completes the COMMIT after the request has been answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_deadline_during_commit_is_answered_unfinished_not_refused() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-commit-deadline-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let app = statistics_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x7d; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let period = month_code(prior);
    let publish_uri = format!(
        "/v1/statistics/records-by-category/releases/{period}/versions?accessProfile=publisher"
    );
    let withdraw_uri = format!(
        "/v1/statistics/records-by-category/releases/{period}/versions/1/withdrawal?accessProfile=publisher"
    );
    for (table, uri, key, body, operation_id, retained) in [
        (
            "registry_statistical_release_versions",
            &publish_uri,
            "commit-deadline-publish",
            json!({"status":"final"}),
            "statistics.records-by-category.publish-release",
            StatusCode::CREATED,
        ),
        (
            "registry_statistical_release_withdrawals",
            &withdraw_uri,
            "commit-deadline-withdrawal",
            json!({"reason":"source-data-error"}),
            "statistics.records-by-category.withdraw-release",
            StatusCode::OK,
        ),
    ] {
        // The insert holds the transaction for 1.5 seconds and its COMMIT then
        // runs for 2.75 seconds. The work deadline is 3.5 seconds, the outer
        // deadline less the terminal audit reserve, so it passes during COMMIT.
        install_slow_insert(&database, table, "1.5").await;
        install_commit_fault(&database, table, "PERFORM pg_catalog.pg_sleep(2.75);").await;
        let headers = [
            ("content-type", "application/json"),
            ("idempotency-key", key),
        ];
        let response = send_with_deadline(
            &app,
            Method::POST,
            uri,
            Some(claims("publisher", false)),
            &headers,
            serde_json::to_vec(&body).expect("request body serializes"),
            Some(tokio::time::Instant::now() + Duration::from_secs(4)),
        )
        .await;
        let committed = tokio::time::Instant::now() + Duration::from_secs(60);
        while release_row_count(&database, table).await == 0 {
            assert!(
                tokio::time::Instant::now() < committed,
                "the COMMIT the deadline abandoned never became durable in {table}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        remove_slow_insert(&database, table).await;
        remove_commit_fault(&database, table).await;
        assert_answered_unfinished(&database, operation_id);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_json(response).await["code"], "source.unavailable");

        let retried = send(
            &app,
            Method::POST,
            uri,
            Some(claims("publisher", false)),
            &headers,
            serde_json::to_vec(&body).expect("request body serializes"),
        )
        .await;
        assert_eq!(
            retried.status(),
            retained,
            "the same key recovers the retained response of the durable write"
        );
        assert_eq!(release_row_count(&database, table).await, 1);
    }
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

/// Makes every COMMIT that inserted into `table` run `body` first, through a
/// deferred constraint trigger.
async fn install_commit_fault(database: &TestDatabase, table: &str, body: &str) {
    database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION public.test_release_commit_fault()
               RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN {body} RETURN NULL; END $$;
             GRANT EXECUTE ON FUNCTION public.test_release_commit_fault() TO PUBLIC;
             CREATE CONSTRAINT TRIGGER test_release_commit_fault
               AFTER INSERT ON registry_internal.{table}
               DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
               EXECUTE FUNCTION public.test_release_commit_fault();"
        ))
        .await
        .expect("administrator installs the deferred commit fault");
}

async fn remove_commit_fault(database: &TestDatabase, table: &str) {
    database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER test_release_commit_fault ON registry_internal.{table};
             DROP FUNCTION public.test_release_commit_fault();"
        ))
        .await
        .expect("administrator removes the deferred commit fault");
}

/// Makes every insert into `table` take `seconds` longer inside its own
/// statement, before the transaction reaches COMMIT.
async fn install_slow_insert(database: &TestDatabase, table: &str, seconds: &str) {
    database
        .admin
        .batch_execute(&format!(
            "CREATE FUNCTION public.test_release_slow_insert()
               RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN PERFORM pg_catalog.pg_sleep({seconds}); RETURN NULL; END $$;
             GRANT EXECUTE ON FUNCTION public.test_release_slow_insert() TO PUBLIC;
             CREATE TRIGGER test_release_slow_insert
               AFTER INSERT ON registry_internal.{table}
               FOR EACH ROW EXECUTE FUNCTION public.test_release_slow_insert();"
        ))
        .await
        .expect("administrator installs the slow insert");
}

async fn remove_slow_insert(database: &TestDatabase, table: &str) {
    database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER test_release_slow_insert ON registry_internal.{table};
             DROP FUNCTION public.test_release_slow_insert();"
        ))
        .await
        .expect("administrator removes the slow insert");
}

async fn release_row_count(database: &TestDatabase, table: &str) -> i64 {
    database
        .admin
        .query_one(
            &format!("SELECT count(*) FROM registry_internal.{table}"),
            &[],
        )
        .await
        .expect("release rows read")
        .get(0)
}

/// Asserts that the latest attempt for `operation_id` was answered by one
/// `unfinished` response under its own correlation and by nothing else.
fn assert_answered_unfinished(database: &TestDatabase, operation_id: &str) {
    let entries = database.audit_entries();
    let attempt = entries
        .iter()
        .rfind(|entry| {
            entry["phase"] == "request" && entry["record"]["operationId"] == operation_id
        })
        .unwrap_or_else(|| panic!("no audit attempt for {operation_id}: {entries:#?}"));
    let journal = entries
        .iter()
        .filter(|entry| entry["correlation"] == attempt["correlation"])
        .map(|entry| {
            (
                entry["phase"].as_str().unwrap_or_default(),
                entry["record"]["phase"].as_str().unwrap_or_default(),
                entry["record"]["outcome"].as_str().unwrap_or_default(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        journal,
        [("request", "attempt", ""), ("response", "unfinished", "")],
        "an unproven commit is answered unfinished, never refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn computation_statement_obeys_the_request_deadline_and_persists_nothing() {
    let database = TestDatabase::create(3).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-deadline-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    seed_records(&pool, lock_key, &identity, &compiled, today, prior).await;
    let entity = &compiled.entities()["record"];
    let source_columns = [
        format!(
            "record_id AS {}",
            quote_identifier(&entity.canonical_id.sql_name)
        ),
        format!(
            "record_revision AS {}",
            quote_identifier(SOURCE_VIEW_REVISION_COLUMN)
        ),
    ]
    .into_iter()
    .chain(entity.stored_fields.iter().map(|field| {
        format!(
            "{} AS {}",
            quote_identifier(&field.physical_name),
            quote_identifier(&field.logical.sql_name)
        )
    }))
    .collect::<Vec<_>>()
    .join(", ");
    migration
        .batch_execute(&format!(
            "CREATE FUNCTION registry_internal.statistics_test_delay()
             RETURNS boolean LANGUAGE sql VOLATILE
             SET search_path = pg_catalog
             AS 'SELECT true FROM pg_catalog.pg_sleep(1)';
             CREATE OR REPLACE VIEW registry_source.{source_view}
             WITH (security_invoker=true)
             AS SELECT {source_columns}
                  FROM registry_data.{table}
                 WHERE record_lifecycle = 'active'
                   AND registry_internal.statistics_test_delay()",
            source_view = quote_identifier(&entity.source_relation.sql_name),
            table = quote_identifier(&entity.physical_table),
        ))
        .await
        .expect("fixture makes the grouped source statement observably slow");
    migration_task.abort();
    let app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x76; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let started = std::time::Instant::now();
    let response = send_with_deadline(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=analyst&from={0}&to={0}",
            month_code(today)
        ),
        Some(claims("analyst", true)),
        &[],
        Vec::new(),
        Some(tokio::time::Instant::now() + Duration::from_millis(25)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the database statement exceeded the caller's absolute deadline"
    );
    let (mut blocker, blocker_task) = database.connect_migration().await;
    let blocker_transaction = blocker
        .transaction()
        .await
        .expect("blocking transaction opens");
    blocker_transaction
        .batch_execute(
            "LOCK TABLE registry_internal.registry_statistical_release_versions
             IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .expect("release table is locked for the cancellation probe");
    let release_read = send_with_deadline(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category/releases?accessProfile=reader",
        Some(claims("reader", false)),
        &[],
        Vec::new(),
        Some(tokio::time::Instant::now() + Duration::from_millis(25)),
    )
    .await;
    assert_eq!(release_read.status(), StatusCode::GATEWAY_TIMEOUT);
    blocker_transaction
        .rollback()
        .await
        .expect("blocking transaction rolls back");
    blocker_task.abort();
    let persisted: i64 = database
        .admin
        .query_one(
            "SELECT
                (SELECT count(*) FROM registry_internal.registry_statistical_release_versions)
              + (SELECT count(*) FROM registry_internal.registry_statistical_release_contents)
              + (SELECT count(*) FROM registry_internal.registry_idempotency)",
            &[],
        )
        .await
        .expect("persisted result count reads")
        .get(0);
    assert_eq!(persisted, 0);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn domain_violation_is_value_free_and_persists_no_release() {
    let database = TestDatabase::create(3).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-domain-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    seed_records(&pool, lock_key, &identity, &compiled, today, prior).await;
    let entity = &compiled.entities()["record"];
    let category = &entity.fields["category"].physical_name;
    let constraints = database
        .admin
        .query(
            "SELECT constraint_row.conname
               FROM pg_catalog.pg_constraint AS constraint_row
              WHERE constraint_row.conrelid = pg_catalog.to_regclass($1)
                AND constraint_row.contype = 'c'
                AND pg_catalog.pg_get_constraintdef(constraint_row.oid) LIKE '%' || $2 || '%'",
            &[
                &format!("registry_data.{}", quote_identifier(&entity.physical_table)),
                category,
            ],
        )
        .await
        .expect("dimension constraints resolve");
    assert!(
        !constraints.is_empty(),
        "the vocabulary has a storage check"
    );
    for constraint in constraints {
        let constraint: String = constraint.get(0);
        database
            .admin
            .batch_execute(&format!(
                "ALTER TABLE registry_data.{} DROP CONSTRAINT {}",
                quote_identifier(&entity.physical_table),
                quote_identifier(&constraint)
            ))
            .await
            .expect("fixture removes the storage check to simulate corrupt source data");
    }
    let canary = "undeclared-category-value-canary";
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{} SET {} = $1 WHERE record_id = $2::text::uuid",
                quote_identifier(&entity.physical_table),
                quote_identifier(category)
            ),
            &[&canary, &"00000000-0000-4000-8000-000000000001"],
        )
        .await
        .expect("fixture inserts an out-of-domain source value");
    let app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x77; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let response = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=analyst-wide&from={0}&to={0}",
            month_code(today)
        ),
        Some(claims("analyst-wide", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_bytes(response).await;
    let text = String::from_utf8(body).expect("problem body is UTF-8");
    assert!(text.contains("statistical-dataset.domain-violation"));
    let problem: Value = serde_json::from_str(&text).expect("domain problem is JSON");
    assert_eq!(
        problem["fieldPath"],
        "statisticalDatasets[id=records-by-category].dimensions[id=category]"
    );
    assert!(!text.contains(canary));
    let persisted: i64 = database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_statistical_release_versions",
            &[],
        )
        .await
        .expect("release count reads")
        .get(0);
    assert_eq!(persisted, 0);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_and_series_refuse_period_and_response_cell_caps() {
    let database = TestDatabase::create(2).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(cap_registry());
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
            label: "package-statistics-caps-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let app = statistics_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x78; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let cell_cap_start = today
        .checked_sub_days(Days::new(200))
        .expect("cell-cap range start exists");
    let cases = [
        (
            format!(
                "/v1/statistics/daily-by-category:live?accessProfile=analyst&from=2025-01-01&to={today}"
            ),
            claims("analyst", true),
        ),
        (
            format!(
                "/v1/statistics/daily-by-category:live?accessProfile=analyst&from={cell_cap_start}&to={today}"
            ),
            claims("analyst", true),
        ),
        (
            format!(
                "/v1/statistics/daily-by-category/releases:series?accessProfile=reader&from=2025-01-01&to={today}"
            ),
            claims("reader", false),
        ),
    ];
    for (uri, claims) in cases {
        let response = send(&app, Method::GET, &uri, Some(claims), &[], Vec::new()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "query.invalid");
        assert_ne!(problem["fieldPath"], "period");
    }

    let release_day = today
        .checked_sub_days(Days::new(1))
        .expect("prior day exists");
    let release = send(
        &app,
        Method::POST,
        &format!(
            "/v1/statistics/daily-by-category/releases/{release_day}/versions?accessProfile=publisher"
        ),
        Some(claims("publisher", false)),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", "series-cell-cap"),
        ],
        serde_json::to_vec(&json!({"status":"final"})).expect("publish body serializes"),
    )
    .await;
    assert_eq!(release.status(), StatusCode::CREATED);
    let stored: Vec<u8> = database
        .admin
        .query_one(
            "SELECT document
               FROM registry_internal.registry_statistical_release_contents
              WHERE dataset_id = 'daily-by-category' AND period_code = $1",
            &[&release_day.to_string()],
        )
        .await
        .expect("stored release reads")
        .get(0);
    let template: Value = serde_json::from_slice(&stored).expect("stored release is JSON");
    let series_start = release_day
        .checked_sub_days(Days::new(196))
        .expect("series cell-cap start exists");
    for offset in 1..197_u64 {
        let period = release_day
            .checked_sub_days(Days::new(offset))
            .expect("series fixture day exists");
        let end = period
            .checked_add_days(Days::new(1))
            .expect("series fixture end exists");
        let mut document = template.clone();
        document["periods"][0]["code"] = json!(period.to_string());
        document["periods"][0]["start"] = json!(period.to_string());
        document["periods"][0]["end"] = json!(end.to_string());
        document["periods"][0]["referenceDate"] = json!(period.to_string());
        document["release"]["period"] = json!(period.to_string());
        for table in document["tables"]
            .as_array_mut()
            .expect("template tables are an array")
        {
            for cell in table["cells"]
                .as_array_mut()
                .expect("template cells are an array")
            {
                cell["period"] = json!(period.to_string());
            }
        }
        let document: registry_breg::statistics::StatisticsDocument =
            serde_json::from_value(document).expect("series fixture document decodes");
        let canonical = registry_breg::statistics::canonical_document_and_digest(&document)
            .expect("series fixture document canonicalizes");
        database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_statistical_release_versions
                     (dataset_id, period_code, release_version, release_status,
                      history_head_position, snapshot_reference, computed_at,
                      package_digest, definition_digest, content_digest)
                 SELECT dataset_id, $1, release_version, release_status,
                        history_head_position, snapshot_reference, computed_at,
                        package_digest, definition_digest, $2
                   FROM registry_internal.registry_statistical_release_versions
                  WHERE dataset_id = 'daily-by-category' AND period_code = $3",
                &[
                    &period.to_string(),
                    &canonical.content_digest,
                    &release_day.to_string(),
                ],
            )
            .await
            .expect("series fixture header inserts");
        database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_statistical_release_contents
                     (dataset_id, period_code, release_version, document)
                 VALUES ('daily-by-category', $1, 1, $2)",
                &[&period.to_string(), &canonical.bytes],
            )
            .await
            .expect("series fixture content inserts");
    }
    let series_cell_cap = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/daily-by-category/releases:series?accessProfile=reader&from={series_start}&to={release_day}"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(series_cell_cap.status(), StatusCode::BAD_REQUEST);
    let problem = body_json(series_cell_cap).await;
    assert_eq!(problem["code"], "query.invalid");
    assert!(
        problem.get("fieldPath").is_none(),
        "cell caps describe the whole response"
    );
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET maintenance_status = 'failed',
                    maintenance_target_package_digest = $1
              WHERE singleton",
            &[&format!("sha256:{}", "4".repeat(64))],
        )
        .await
        .expect("fixture makes database access unavailable");
    let preflight = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/daily-by-category:live?accessProfile=analyst&from={cell_cap_start}&to={today}"
        ),
        Some(claims("analyst", true)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(preflight.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(preflight).await["code"], "query.invalid");
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generated_openapi_validates_the_actual_statistical_http_wire_contract() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-openapi-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();

    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let current_period = month_code(today);
    let prior_period = month_code(prior);
    seed_records(&pool, lock_key, &identity, &compiled, today, prior).await;
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into())
            .expect("audit profile is keyed"),
    );
    let app = statistics_router(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        audit.clone(),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let publish_pause = StatisticsPublishPause::default();
    let paused_app = statistics_router(
        pool,
        compiled.clone(),
        identity.clone(),
        lock_key,
        audit,
        Arc::new(std::sync::Mutex::new(Vec::new())),
        Some(publish_pause.clone()),
    );

    let analyst_openapi = openapi_for(&app, "analyst", true).await;
    let reader_openapi = openapi_for(&app, "reader", false).await;
    let publisher_openapi = openapi_for(&app, "publisher", false).await;
    let live_path = "/v1/statistics/records-by-category:live";
    let list_path = "/v1/statistics/records-by-category/releases";
    let definitions_path = "/v1/statistics/records-by-category/releases:definitions";
    let series_path = "/v1/statistics/records-by-category/releases:series";
    let latest_path = "/v1/statistics/records-by-category/releases/{period}";
    let publish_path = "/v1/statistics/records-by-category/releases/{period}/versions";
    let dry_run_path = "/v1/statistics/records-by-category/releases/{period}/versions:dry-run";
    let exact_path = "/v1/statistics/records-by-category/releases/{period}/versions/{version}";
    let withdrawal_path =
        "/v1/statistics/records-by-category/releases/{period}/versions/{version}/withdrawal";

    assert_operation_parameters(
        &analyst_openapi,
        live_path,
        "get",
        &[
            ("query", "accessProfile", false),
            ("query", "from", false),
            ("query", "to", false),
            ("query", "table", false),
            ("query", "measure", false),
            ("query", "dimension.category", false),
            ("header", "Accept", false),
            ("header", "traceparent", false),
        ],
    );
    let live_profile =
        operation_parameter(&analyst_openapi, live_path, "get", "query", "accessProfile");
    assert_eq!(live_profile["schema"]["default"], "analyst");
    assert_operation_parameters(
        &reader_openapi,
        list_path,
        "get",
        &[
            ("query", "cursor", false),
            ("query", "definitionDigest", false),
            ("query", "limit", false),
            ("query", "accessProfile", false),
            ("header", "traceparent", false),
        ],
    );
    assert_operation_parameters(
        &reader_openapi,
        definitions_path,
        "get",
        &[
            ("query", "accessProfile", false),
            ("header", "traceparent", false),
        ],
    );
    assert_operation_parameters(
        &reader_openapi,
        series_path,
        "get",
        &[
            ("query", "accessProfile", false),
            ("query", "definitionDigest", false),
            ("query", "from", true),
            ("query", "status", false),
            ("query", "to", true),
            ("query", "table", false),
            ("query", "measure", false),
            ("query", "dimension.category", false),
            ("header", "Accept", false),
            ("header", "traceparent", false),
        ],
    );
    assert_operation_parameters(
        &reader_openapi,
        latest_path,
        "get",
        &[
            ("path", "period", true),
            ("query", "accessProfile", false),
            ("query", "definitionDigest", false),
            ("query", "status", false),
            ("query", "table", false),
            ("query", "measure", false),
            ("query", "dimension.category", false),
            ("header", "Accept", false),
            ("header", "traceparent", false),
        ],
    );
    assert_operation_parameters(
        &reader_openapi,
        exact_path,
        "get",
        &[
            ("path", "period", true),
            ("path", "version", true),
            ("query", "accessProfile", false),
            ("query", "definitionDigest", false),
            ("query", "table", false),
            ("query", "measure", false),
            ("query", "dimension.category", false),
            ("header", "Accept", false),
            ("header", "traceparent", false),
        ],
    );
    assert_operation_parameters(
        &publisher_openapi,
        publish_path,
        "post",
        &[
            ("path", "period", true),
            ("query", "accessProfile", false),
            ("header", "Idempotency-Key", true),
            ("header", "traceparent", false),
        ],
    );
    assert_operation_parameters(
        &publisher_openapi,
        dry_run_path,
        "post",
        &[
            ("path", "period", true),
            ("query", "accessProfile", false),
            ("header", "traceparent", false),
        ],
    );
    assert_operation_parameters(
        &publisher_openapi,
        withdrawal_path,
        "post",
        &[
            ("path", "period", true),
            ("path", "version", true),
            ("query", "accessProfile", false),
            ("header", "Idempotency-Key", true),
            ("header", "traceparent", false),
        ],
    );
    assert_operation_media(
        &analyst_openapi,
        live_path,
        "get",
        "200",
        &["application/json", "text/csv"],
    );
    assert_operation_media(
        &reader_openapi,
        list_path,
        "get",
        "200",
        &["application/json"],
    );
    assert_operation_media(
        &reader_openapi,
        definitions_path,
        "get",
        "200",
        &["application/json"],
    );
    for path in [series_path, latest_path, exact_path] {
        assert_operation_media(
            &reader_openapi,
            path,
            "get",
            "200",
            &["application/json", "text/csv"],
        );
    }
    assert_request_media(
        &publisher_openapi,
        publish_path,
        "post",
        &["application/json"],
    );
    assert_request_media(
        &publisher_openapi,
        dry_run_path,
        "post",
        &["application/json"],
    );
    assert_request_media(
        &publisher_openapi,
        withdrawal_path,
        "post",
        &["application/json"],
    );
    assert_operation_media(
        &publisher_openapi,
        publish_path,
        "post",
        "201",
        &["application/json"],
    );
    assert_operation_media(
        &publisher_openapi,
        dry_run_path,
        "post",
        "200",
        &["application/json"],
    );
    assert_operation_media(
        &publisher_openapi,
        withdrawal_path,
        "post",
        "200",
        &["application/json"],
    );

    // Every compiled statistical route validates its live 403 refusal against OpenAPI.
    for (openapi, path, method, uri, caller, headers, body) in [
        (
            &analyst_openapi,
            live_path,
            "get",
            format!("{live_path}?accessProfile=reader&from={prior_period}&to={current_period}"),
            claims("reader", false),
            vec![],
            Vec::new(),
        ),
        (
            &reader_openapi,
            list_path,
            "get",
            format!("{list_path}?accessProfile=seed"),
            claims("seed", false),
            vec![],
            Vec::new(),
        ),
        (
            &reader_openapi,
            series_path,
            "get",
            format!("{series_path}?accessProfile=seed&from={prior_period}&to={prior_period}"),
            claims("seed", false),
            vec![],
            Vec::new(),
        ),
        (
            &reader_openapi,
            latest_path,
            "get",
            format!("/v1/statistics/records-by-category/releases/{prior_period}?accessProfile=seed"),
            claims("seed", false),
            vec![],
            Vec::new(),
        ),
        (
            &reader_openapi,
            exact_path,
            "get",
            format!("/v1/statistics/records-by-category/releases/{prior_period}/versions/1?accessProfile=seed"),
            claims("seed", false),
            vec![],
            Vec::new(),
        ),
        (
            &publisher_openapi,
            publish_path,
            "post",
            format!("/v1/statistics/records-by-category/releases/{prior_period}/versions?accessProfile=reader"),
            claims("reader", false),
            vec![
                ("content-type", "application/json"),
                ("idempotency-key", "openapi-forbidden-publish"),
            ],
            serde_json::to_vec(&json!({"status":"provisional"})).expect("body serializes"),
        ),
        (
            &publisher_openapi,
            dry_run_path,
            "post",
            format!("/v1/statistics/records-by-category/releases/{prior_period}/versions:dry-run?accessProfile=reader"),
            claims("reader", false),
            vec![("content-type", "application/json")],
            serde_json::to_vec(&json!({"status":"provisional"})).expect("body serializes"),
        ),
        (
            &publisher_openapi,
            withdrawal_path,
            "post",
            format!("/v1/statistics/records-by-category/releases/{prior_period}/versions/1/withdrawal?accessProfile=reader"),
            claims("reader", false),
            vec![
                ("content-type", "application/json"),
                ("idempotency-key", "openapi-forbidden-withdrawal"),
            ],
            serde_json::to_vec(&json!({"reason":"source-data-error"})).expect("body serializes"),
        ),
    ] {
        let http_method = if method == "post" {
            Method::POST
        } else {
            Method::GET
        };
        let denied = send(&app, http_method, &uri, Some(caller), &headers, body).await;
        let denied = validate_openapi_json_response(openapi, path, method, denied, 403).await;
        assert_eq!(denied["code"], "profile.not-authorized", "{method} {path}");
    }

    // Omitting accessProfile on a publisher route admits the sole publisher profile.
    let dry_run_body = json!({"status":"provisional"});
    validate_openapi_request(&publisher_openapi, dry_run_path, "post", &dry_run_body);
    let dry_run = send(
        &app,
        Method::POST,
        &format!("/v1/statistics/records-by-category/releases/{prior_period}/versions:dry-run"),
        Some(claims("publisher", false)),
        &[("content-type", "application/json")],
        serde_json::to_vec(&dry_run_body).expect("dry-run request serializes"),
    )
    .await;
    let dry_run =
        validate_openapi_json_response(&publisher_openapi, dry_run_path, "post", dry_run, 200)
            .await;
    assert_eq!(dry_run["document"]["release"]["version"], 1);

    let live = send(
        &app,
        Method::GET,
        &format!("{live_path}?from={prior_period}&to={current_period}"),
        Some(claims("analyst", true)),
        &[],
        Vec::new(),
    )
    .await;
    let live = validate_openapi_json_response(&analyst_openapi, live_path, "get", live, 200).await;
    assert_eq!(live["live"]["accessProfile"], "analyst");

    let refused = publish(
        &app,
        &current_period,
        "openapi-unended-period",
        "final",
        claims("publisher", false),
    )
    .await;
    let refused =
        validate_openapi_json_response(&publisher_openapi, publish_path, "post", refused, 422)
            .await;
    assert_eq!(refused["code"], "statistical-dataset.release-refused");
    assert_eq!(refused["refusalCode"], "period-not-ended");

    let publish_body = json!({"status":"provisional"});
    validate_openapi_request(&publisher_openapi, publish_path, "post", &publish_body);
    let published = send(
        &app,
        Method::POST,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}/versions?accessProfile=publisher"
        ),
        Some(claims("publisher", false)),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", "openapi-wire-publication"),
        ],
        serde_json::to_vec(&publish_body).expect("publication request serializes"),
    )
    .await;
    let published =
        validate_openapi_json_response(&publisher_openapi, publish_path, "post", published, 201)
            .await;
    assert_eq!(published["version"], 1);

    let conflict_date = prior
        .with_day(1)
        .expect("prior month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("second prior month exists");
    let conflict_period = month_code(conflict_date);
    let conflict_app = paused_app.clone();
    let conflict_period_for_request = conflict_period.clone();
    let conflict_task = tokio::spawn(async move {
        publish(
            &conflict_app,
            &conflict_period_for_request,
            "openapi-version-conflict",
            "final",
            claims("publisher", false),
        )
        .await
    });
    publish_pause.wait_until_reached().await;
    let definition_digest =
        &compiled.statistical_datasets()["records-by-category"].definition_digest;
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_versions
                 (dataset_id, period_code, release_version, release_status,
                  history_head_position, snapshot_reference, computed_at,
                  package_digest, definition_digest, content_digest)
             SELECT 'records-by-category', $1, 1, 'final', 1,
                    snapshot_reference, transaction_timestamp(), $2, $3, $4
               FROM registry_internal.registry_revision_commits
              WHERE commit_position = 0",
            &[
                &conflict_period,
                &identity.package_digest,
                definition_digest,
                &format!("sha256:{}", "0".repeat(64)),
            ],
        )
        .await
        .expect("fixture installs a competing release based on a newer head");
    publish_pause.resume();
    let conflict = conflict_task.await.expect("conflicting publication joins");
    let conflict =
        validate_openapi_json_response(&publisher_openapi, publish_path, "post", conflict, 409)
            .await;
    assert_eq!(conflict["code"], "statistical-dataset.version-conflict");

    let limit = operation_parameter(&reader_openapi, list_path, "get", "query", "limit");
    assert_eq!(
        limit["schema"],
        json!({"type":"integer","minimum":1,"maximum":100,"default":50})
    );
    let cursor = operation_parameter(&reader_openapi, list_path, "get", "query", "cursor");
    assert_eq!(cursor["schema"]["type"], "string");
    for (query, code) in [
        ("limit=0", "query.invalid"),
        ("cursor=invalid", "query.cursor-invalid"),
    ] {
        let refused = send(
            &app,
            Method::GET,
            &format!("{list_path}?accessProfile=reader&{query}"),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        let problem =
            validate_openapi_json_response(&reader_openapi, list_path, "get", refused, 400).await;
        assert_eq!(problem["code"], code);
    }

    let list = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category/releases?accessProfile=reader&limit=10",
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    let list = validate_openapi_json_response(&reader_openapi, list_path, "get", list, 200).await;
    assert_eq!(list["items"][0]["version"], 1);

    let series = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases:series?accessProfile=reader&from={prior_period}&to={prior_period}"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    let series =
        validate_openapi_json_response(&reader_openapi, series_path, "get", series, 200).await;
    assert_eq!(series["periods"][0]["version"]["version"], 1);

    for (path, uri) in [
        (
            latest_path,
            format!(
                "/v1/statistics/records-by-category/releases/{prior_period}?accessProfile=reader"
            ),
        ),
        (
            exact_path,
            format!(
                "/v1/statistics/records-by-category/releases/{prior_period}/versions/1?accessProfile=reader"
            ),
        ),
    ] {
        let response = send(
            &app,
            Method::GET,
            &uri,
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        let response =
            validate_openapi_json_response(&reader_openapi, path, "get", response, 200).await;
        assert_eq!(response["release"]["version"], 1);
    }

    let withdrawal_body = json!({"reason":"source-data-error"});
    validate_openapi_request(
        &publisher_openapi,
        withdrawal_path,
        "post",
        &withdrawal_body,
    );
    let withdrawn = send(
        &app,
        Method::POST,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}/versions/1/withdrawal?accessProfile=publisher"
        ),
        Some(claims("publisher", false)),
        &[
            ("content-type", "application/json"),
            ("idempotency-key", "openapi-wire-withdrawal"),
        ],
        serde_json::to_vec(&withdrawal_body).expect("withdrawal request serializes"),
    )
    .await;
    let withdrawn =
        validate_openapi_json_response(&publisher_openapi, withdrawal_path, "post", withdrawn, 200)
            .await;
    assert_eq!(withdrawn["withdrawal"]["reason"], "source-data-error");
    assert!(withdrawn.get("contentDigest").is_none());

    let withdrawn_list = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category/releases?accessProfile=reader",
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    let withdrawn_list =
        validate_openapi_json_response(&reader_openapi, list_path, "get", withdrawn_list, 200)
            .await;
    let withdrawn_item = withdrawn_list["items"]
        .as_array()
        .expect("release items")
        .iter()
        .find(|item| item["period"] == prior_period.as_str() && item["version"] == 1)
        .expect("the withdrawn version stays listed");
    assert_eq!(withdrawn_item["withdrawal"]["reason"], "source-data-error");
    assert!(withdrawn_item.get("contentDigest").is_none());

    let gone = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior_period}/versions/1?accessProfile=reader"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    let gone = validate_openapi_json_response(&reader_openapi, exact_path, "get", gone, 410).await;
    assert_eq!(gone["code"], "statistical-dataset.version-withdrawn");
    assert_eq!(gone["reasonCode"], "source-data-error");

    corrupt_category_dimension(&database, &compiled).await;
    let domain = send(
        &app,
        Method::GET,
        &format!("{live_path}?accessProfile=analyst&from={current_period}&to={current_period}"),
        Some(claims("analyst", true)),
        &[],
        Vec::new(),
    )
    .await;
    let domain =
        validate_openapi_json_response(&analyst_openapi, live_path, "get", domain, 500).await;
    assert_eq!(domain["code"], "statistical-dataset.domain-violation");
    assert_eq!(
        domain["fieldPath"],
        "statisticalDatasets[id=records-by-category].dimensions[id=category]"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caller_filtered_openapi_hides_an_inaccessible_statistical_default() {
    let database = TestDatabase::create(2).await;
    let (migration, migration_task) = database.connect_migration().await;
    let mut source = statistics_registry_source();
    source["accessProfiles"]["analyst"]["requiredScopes"] = json!(["statistics.narrow"]);
    let compiled = Arc::new(compile_statistics_registry(source));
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
            label: "package-statistics-openapi-ambiguous-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let app = statistics_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x7d; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let openapi = openapi_for(&app, "analyst-wide", true).await;
    let reader_openapi = openapi_for(&app, "reader", false).await;
    let path = "/v1/statistics/records-by-category:live";
    let list_path = "/v1/statistics/records-by-category/releases";
    let profile = operation_parameter(&openapi, path, "get", "query", "accessProfile");
    assert_eq!(profile["required"], false);
    assert!(profile["schema"].get("default").is_none());
    assert_eq!(profile["schema"]["const"], "analyst-wide");
    assert!(profile["description"]
        .as_str()
        .unwrap()
        .contains("400 access-profile.ambiguous"));
    let operation = &openapi["paths"][path]["get"];
    assert_eq!(operation["x-registry-accessProfile"], "analyst-wide");
    assert!(operation.get("x-registry-accessProfiles").is_none());
    assert!(operation.get("x-registry-defaultAccessProfile").is_none());
    assert!(!serde_json::to_string(operation)
        .unwrap()
        .contains("\"analyst\""));
    let period = month_code(Utc::now().date_naive());

    let omitted = send(
        &app,
        Method::GET,
        &format!("{path}?from={period}&to={period}"),
        Some(claims("analyst-wide", true)),
        &[],
        Vec::new(),
    )
    .await;
    let omitted = validate_openapi_json_response(&openapi, path, "get", omitted, 200).await;
    assert_eq!(omitted["live"]["accessProfile"], "analyst-wide");

    let explicit = send(
        &app,
        Method::GET,
        &format!("{path}?accessProfile=analyst-wide&from={period}&to={period}"),
        Some(claims("analyst-wide", true)),
        &[],
        Vec::new(),
    )
    .await;
    let explicit = validate_openapi_json_response(&openapi, path, "get", explicit, 200).await;
    assert_eq!(explicit["live"]["accessProfile"], "analyst-wide");

    // Without the configured default's scope, omitting accessProfile on a release route
    // where both analyst-wide and reader admit returns 400 access-profile.ambiguous
    // without appending a refusal audit record.
    let audit_before_ambiguous = database.audit_records().len();
    let ambiguous = send(
        &app,
        Method::GET,
        list_path,
        Some(claims("analyst-wide", true)),
        &[],
        Vec::new(),
    )
    .await;
    let ambiguous =
        validate_openapi_json_response(&openapi, list_path, "get", ambiguous, 400).await;
    assert_eq!(ambiguous["code"], "access-profile.ambiguous");
    assert_eq!(
        ambiguous["accessProfiles"],
        json!(["analyst-wide", "reader"])
    );
    assert_eq!(
        database.audit_records().len(),
        audit_before_ambiguous,
        "400 access-profile.ambiguous returns directly without a refusal audit record"
    );

    // When only reader admits a release route (configured default analyst does not),
    // omitting accessProfile admits reader.
    let sole_reader = send(
        &app,
        Method::GET,
        list_path,
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    let sole_reader =
        validate_openapi_json_response(&reader_openapi, list_path, "get", sole_reader, 200).await;
    assert_eq!(sole_reader["items"], json!([]));
    assert_eq!(
        sole_reader["pageInfo"],
        json!({"hasMore":false,"nextCursor":null})
    );

    // When no profile admits an omitted selector on :live, the route answers 403
    // profile.not-authorized (validating against OpenAPI) and journals a refusal.
    let audit_before_denied = database.audit_records().len();
    let denied = send(
        &app,
        Method::GET,
        &format!("{path}?from={period}&to={period}"),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    let denied = validate_openapi_json_response(&openapi, path, "get", denied, 403).await;
    assert_eq!(denied["code"], "profile.not-authorized");
    assert_eq!(database.audit_records().len(), audit_before_denied + 1);
    assert_eq!(
        database.audit_records()[audit_before_denied]["phase"],
        "refusal"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quarterly_ranges_reject_multibyte_malformed_periods_without_panicking() {
    let database = TestDatabase::create(2).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(quarterly_registry());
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
            label: "package-statistics-quarter-period-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let app = statistics_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x7e; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let analyst_openapi = openapi_for(&app, "analyst", true).await;
    let live_path = "/v1/statistics/records-by-category:live";
    for (query, field_path) in [
        ("from=2025%E2%82%AC&to=2025-Q1", "from"),
        ("from=2025-Q1&to=2025%E2%82%AC", "to"),
    ] {
        let malformed = send(
            &app,
            Method::GET,
            &format!("{live_path}?accessProfile=analyst&{query}"),
            Some(claims("analyst", true)),
            &[],
            Vec::new(),
        )
        .await;
        let malformed =
            validate_openapi_json_response(&analyst_openapi, live_path, "get", malformed, 400)
                .await;
        assert_eq!(malformed["code"], "query.invalid");
        assert_eq!(malformed["fieldPath"], field_path);
    }

    let valid_live = send(
        &app,
        Method::GET,
        &format!("{live_path}?accessProfile=analyst&from=2025-Q1&to=2025-Q1"),
        Some(claims("analyst", true)),
        &[],
        Vec::new(),
    )
    .await;
    let valid_live =
        validate_openapi_json_response(&analyst_openapi, live_path, "get", valid_live, 200).await;
    assert_eq!(valid_live["periods"][0]["code"], "2025-Q1");

    let published = publish(
        &app,
        "2025-Q1",
        "quarter-range-release",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let reader_openapi = openapi_for(&app, "reader", false).await;
    let series_path = "/v1/statistics/records-by-category/releases:series";
    for (query, field_path) in [
        ("from=2025%E2%82%AC&to=2025-Q1", "from"),
        ("from=2025-Q1&to=2025%E2%82%AC", "to"),
    ] {
        let malformed = send(
            &app,
            Method::GET,
            &format!("{series_path}?accessProfile=reader&{query}"),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        let malformed =
            validate_openapi_json_response(&reader_openapi, series_path, "get", malformed, 400)
                .await;
        assert_eq!(malformed["code"], "query.invalid");
        assert_eq!(malformed["fieldPath"], field_path);
    }
    let valid_series = send(
        &app,
        Method::GET,
        &format!("{series_path}?accessProfile=reader&from=2025-Q1&to=2025-Q1&status=final"),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    let valid_series =
        validate_openapi_json_response(&reader_openapi, series_path, "get", valid_series, 200)
            .await;
    assert_eq!(valid_series["periods"][0]["code"], "2025-Q1");
    database.cleanup().await;
}

async fn openapi_for(app: &axum::Router, profile: &str, boundaries: bool) -> Value {
    let response = send(
        app,
        Method::GET,
        &format!("/openapi.json?accessProfile={profile}"),
        Some(claims(profile, boundaries)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{profile} OpenAPI serves"
    );
    body_json(response).await
}

fn assert_operation_parameters(
    openapi: &Value,
    path: &str,
    method: &str,
    expected: &[(&str, &str, bool)],
) {
    let actual = openapi["paths"][path][method]["parameters"]
        .as_array()
        .unwrap_or_else(|| panic!("{method} {path} declares parameters"))
        .iter()
        .map(|parameter| {
            (
                parameter["in"]
                    .as_str()
                    .expect("parameter location")
                    .to_owned(),
                parameter["name"]
                    .as_str()
                    .expect("parameter name")
                    .to_owned(),
                parameter["required"]
                    .as_bool()
                    .expect("parameter required flag"),
            )
        })
        .collect::<BTreeSet<_>>();
    let expected = expected
        .iter()
        .map(|(location, name, required)| ((*location).to_owned(), (*name).to_owned(), *required))
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected, "{method} {path} parameter contract");

    let template_parameters = path
        .split('{')
        .skip(1)
        .map(|suffix| {
            suffix
                .split_once('}')
                .unwrap_or_else(|| panic!("{path} has a closed path template"))
                .0
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    let declared_path_parameters = actual
        .iter()
        .filter(|(location, _, _)| location == "path")
        .map(|(_, name, required)| {
            assert!(
                *required,
                "{method} {path} path parameter {name} is required"
            );
            name.clone()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared_path_parameters, template_parameters,
        "{method} {path} declares every and only its path templates"
    );
}

fn operation_parameter<'a>(
    openapi: &'a Value,
    path: &str,
    method: &str,
    location: &str,
    name: &str,
) -> &'a Value {
    openapi["paths"][path][method]["parameters"]
        .as_array()
        .expect("operation parameters are an array")
        .iter()
        .find(|parameter| parameter["in"] == location && parameter["name"] == name)
        .unwrap_or_else(|| panic!("{method} {path} declares {location} parameter {name}"))
}

fn assert_operation_media(
    openapi: &Value,
    path: &str,
    method: &str,
    status: &str,
    expected: &[&str],
) {
    let actual = openapi["paths"][path][method]["responses"][status]["content"]
        .as_object()
        .unwrap_or_else(|| panic!("{method} {path} response {status} declares content"))
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    let expected = expected.iter().map(|value| (*value).to_owned()).collect();
    assert_eq!(actual, expected, "{method} {path} response {status} media");
}

fn assert_request_media(openapi: &Value, path: &str, method: &str, expected: &[&str]) {
    let request = &openapi["paths"][path][method]["requestBody"];
    assert_eq!(
        request["required"], true,
        "{method} {path} request body is required"
    );
    let actual = request["content"]
        .as_object()
        .unwrap_or_else(|| panic!("{method} {path} declares request content"))
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    let expected = expected.iter().map(|value| (*value).to_owned()).collect();
    assert_eq!(actual, expected, "{method} {path} request media");
}

fn validate_openapi_request(openapi: &Value, path: &str, method: &str, document: &Value) {
    let schema =
        &openapi["paths"][path][method]["requestBody"]["content"]["application/json"]["schema"];
    assert_openapi_schema_accepts(
        openapi,
        schema,
        document,
        &format!("{method} {path} request"),
    );
}

async fn validate_openapi_json_response(
    openapi: &Value,
    path: &str,
    method: &str,
    response: Response<Body>,
    expected_status: u16,
) -> Value {
    assert_eq!(
        response.status().as_u16(),
        expected_status,
        "{method} {path}"
    );
    let media = response
        .headers()
        .get("content-type")
        .expect("wire response declares content type")
        .to_str()
        .expect("wire content type is ASCII")
        .split(';')
        .next()
        .expect("wire content type has a media type")
        .trim()
        .to_owned();
    let status = expected_status.to_string();
    let schema = &openapi["paths"][path][method]["responses"][&status]["content"][&media]["schema"];
    assert!(
        schema.is_object(),
        "{method} {path} response {status} documents wire media {media}"
    );
    if method == "post" && expected_status < 300 {
        assert!(response.headers().contains_key("repr-digest"));
        assert!(
            openapi["paths"][path][method]["responses"][&status]["headers"]
                .get("Repr-Digest")
                .is_some()
        );
    }
    let document = body_json(response).await;
    assert_openapi_schema_accepts(
        openapi,
        schema,
        &document,
        &format!("{method} {path} response {status}"),
    );
    document
}

fn assert_openapi_schema_accepts(openapi: &Value, schema: &Value, document: &Value, label: &str) {
    let mut root = schema.clone();
    let root_object = root
        .as_object_mut()
        .unwrap_or_else(|| panic!("{label} schema is an object"));
    root_object.insert(
        "$schema".to_owned(),
        json!("https://json-schema.org/draft/2020-12/schema"),
    );
    root_object.insert("components".to_owned(), openapi["components"].clone());
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&root)
        .unwrap_or_else(|error| {
            panic!("{label} schema compiles after component resolution: {error}")
        });
    assert!(
        validator.is_valid(document),
        "{label} rejects actual wire document: {document}"
    );
}

async fn corrupt_category_dimension(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) {
    let entity = &registry.entities()["record"];
    let category = &entity.fields["category"].physical_name;
    let constraints = database
        .admin
        .query(
            "SELECT constraint_row.conname
               FROM pg_catalog.pg_constraint AS constraint_row
              WHERE constraint_row.conrelid = pg_catalog.to_regclass($1)
                AND constraint_row.contype = 'c'
                AND pg_catalog.pg_get_constraintdef(constraint_row.oid) LIKE '%' || $2 || '%'",
            &[
                &format!("registry_data.{}", quote_identifier(&entity.physical_table)),
                category,
            ],
        )
        .await
        .expect("dimension constraints resolve");
    assert!(
        !constraints.is_empty(),
        "the vocabulary has a storage check"
    );
    for constraint in constraints {
        let constraint: String = constraint.get(0);
        database
            .admin
            .batch_execute(&format!(
                "ALTER TABLE registry_data.{} DROP CONSTRAINT {}",
                quote_identifier(&entity.physical_table),
                quote_identifier(&constraint)
            ))
            .await
            .expect("fixture removes the dimension storage check");
    }
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{} SET {} = 'openapi-domain-canary'
                  WHERE record_id = '00000000-0000-4000-8000-000000000001'::uuid",
                quote_identifier(&entity.physical_table),
                quote_identifier(category)
            ),
            &[],
        )
        .await
        .expect("fixture inserts an out-of-domain source value");
}

fn statistics_router(
    pool: registry_breg::postgres::RuntimePool,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    audit: RegistryAudit,
    trace: Arc<std::sync::Mutex<Vec<String>>>,
    publish_pause: Option<StatisticsPublishPause>,
) -> axum::Router {
    statistics_router_with_pauses(
        pool,
        registry,
        identity,
        lock_key,
        audit,
        trace,
        publish_pause,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn statistics_router_with_pauses(
    pool: registry_breg::postgres::RuntimePool,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    audit: RegistryAudit,
    trace: Arc<std::sync::Mutex<Vec<String>>>,
    publish_pause: Option<StatisticsPublishPause>,
    withdrawal_pause: Option<StatisticsWithdrawalPause>,
) -> axum::Router {
    let statistics = PostgresStatisticsService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit.clone(),
    )
    .with_trace_for_test(trace);
    let statistics = match publish_pause {
        Some(pause) => statistics.with_publish_pause_for_test(pause),
        None => statistics,
    };
    let statistics = match withdrawal_pause {
        Some(pause) => statistics.with_withdrawal_pause_for_test(pause),
        None => statistics,
    };
    statistics_router_over(pool, registry, identity, lock_key, audit, statistics)
}

/// The statistics router over an already configured statistics service.
fn statistics_router_over(
    pool: registry_breg::postgres::RuntimePool,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    audit: RegistryAudit,
    statistics: PostgresStatisticsService,
) -> axum::Router {
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x31; 32]), Duration::from_secs(300))
            .expect("cursor key is valid"),
    );
    let records = Arc::new(PostgresRecordReadService::new(
        pool,
        registry.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit,
        cursors.clone(),
    ));
    let statistics = Arc::new(statistics);
    router(Arc::new(
        HttpService::new(
            registry,
            ReadRuntimeIdentity {
                package_revision: identity.activation_id,
                schema_fingerprint: identity.schema_fingerprint,
            },
            records,
            Arc::new(AlwaysReady),
            cursors,
        )
        .with_statistics(statistics),
    ))
}

/// One seeded record: id, active, category, event date, jurisdiction.
type SeedRow = (&'static str, bool, &'static str, NaiveDate, &'static str);

async fn seed_records(
    pool: &registry_breg::postgres::RuntimePool,
    lock_key: RegistryLockKey,
    identity: &registry_breg::postgres::ExpectedRegistryIdentity,
    registry: &registry_breg::CompiledRegistry,
    today: NaiveDate,
    prior: NaiveDate,
) {
    seed_rows(
        pool,
        lock_key,
        identity,
        registry,
        &default_seed_rows(today, prior),
    )
    .await;
}

async fn seed_rows(
    pool: &registry_breg::postgres::RuntimePool,
    lock_key: RegistryLockKey,
    identity: &registry_breg::postgres::ExpectedRegistryIdentity,
    registry: &registry_breg::CompiledRegistry,
    rows: &[SeedRow],
) {
    let claims = ClaimContext::for_compiled(
        registry,
        "record",
        Some("fixture-seeder".to_owned()),
        "seed",
        None,
        Vec::new(),
    )
    .expect("seed context is compiler-bound");
    let mut client = pool.get_for_test().await.expect("runtime connection opens");
    let transaction = begin_record_transaction_as_role_for_test(
        &mut client,
        lock_key,
        Duration::from_secs(2),
        identity,
        &claims,
    )
    .await
    .expect("seed transaction opens");
    let entity = &registry.entities()["record"];
    let table = quote_identifier(&entity.physical_table);
    let subject = quote_identifier(&entity.fields["subject"].physical_name);
    let active = quote_identifier(&entity.fields["active"].physical_name);
    let category = quote_identifier(&entity.fields["category"].physical_name);
    let event_date = quote_identifier(&entity.fields["event-date"].physical_name);
    let jurisdiction = quote_identifier(&entity.fields["jurisdiction"].physical_name);
    let sql = format!(
        "INSERT INTO registry_data.{table}
             (record_id, record_revision, record_lifecycle,
              {subject}, {active}, {category}, {event_date}, {jurisdiction})
         VALUES ($1::text::uuid, 1, 'active', $1, $2, $3, $4, $5)"
    );
    for &(id, value, code, date, boundary) in rows {
        transaction
            .transaction_for_test()
            .execute(&sql, &[&id, &value, &code, &date, &boundary])
            .await
            .expect("seed row inserts through runtime RLS");
    }
    transaction
        .commit()
        .await
        .expect("seed transaction commits");
}

/// Today: two `a` and one `b`. The prior month: six `a` and one `b`.
fn default_seed_rows(today: NaiveDate, prior: NaiveDate) -> Vec<SeedRow> {
    [
        (
            "00000000-0000-4000-8000-000000000001",
            true,
            "a",
            today,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000002",
            true,
            "a",
            today,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000003",
            true,
            "b",
            today,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000004",
            true,
            "a",
            prior,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000005",
            true,
            "a",
            prior,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000006",
            true,
            "a",
            prior,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000007",
            true,
            "a",
            prior,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000008",
            true,
            "a",
            prior,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000009",
            true,
            "a",
            prior,
            "south",
        ),
        (
            "00000000-0000-4000-8000-000000000010",
            true,
            "b",
            prior,
            "south",
        ),
    ]
    .to_vec()
}

async fn insert_other_definition_release(
    database: &TestDatabase,
    period: &str,
    source_version: i64,
    old_definition_version: i64,
) {
    let old_definition_digest = format!("sha256:{}", "0".repeat(64));
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_versions
                 (dataset_id, period_code, release_version, release_status,
                  history_head_position, snapshot_reference, computed_at,
                  package_digest, definition_digest, content_digest)
             SELECT dataset_id, period_code, $3, release_status,
                    history_head_position, snapshot_reference, computed_at,
                    package_digest, $4, content_digest
               FROM registry_internal.registry_statistical_release_versions
              WHERE dataset_id = 'records-by-category' AND period_code = $1
                AND release_version = $2",
            &[
                &period,
                &source_version,
                &old_definition_version,
                &old_definition_digest,
            ],
        )
        .await
        .expect("fixture inserts an older-definition immutable header");
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_contents
                 (dataset_id, period_code, release_version, document)
             SELECT dataset_id, period_code, $3, document
               FROM registry_internal.registry_statistical_release_contents
              WHERE dataset_id = 'records-by-category' AND period_code = $1
                AND release_version = $2",
            &[&period, &source_version, &old_definition_version],
        )
        .await
        .expect("fixture inserts inaccessible older-definition content");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_population_through_package_apply_starts_a_new_release_series() {
    statistical_successor_release_impact(StatisticalSuccessor::PopulationChange).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sorting_legacy_measures_is_previewed_before_it_hides_the_release_series() {
    statistical_successor_release_impact(StatisticalSuccessor::LegacyUnsorted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn id_sorted_legacy_measures_keep_the_release_readable_after_activation() {
    statistical_successor_release_impact(StatisticalSuccessor::LegacySorted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withdrawn_versions_do_not_count_as_retained_release_impact() {
    statistical_successor_release_impact(StatisticalSuccessor::Withdrawn).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatisticalSuccessor {
    PopulationChange,
    LegacyUnsorted,
    LegacySorted,
    Withdrawn,
}

async fn statistical_successor_release_impact(scenario: StatisticalSuccessor) {
    use registry_breg::migration::{
        apply_verified_package, plan_verified_package, ActivationDeployment, ApplyPrecondition,
        ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest,
    };
    use registry_breg::package::{
        load_package, load_predecessor_package, prepare_historical_statistics_package_for_test,
        prepare_package, PackageBuildRequest, PackageLoadContext, PackageMigrationPlanInput,
        PackageSourceFile,
    };
    use registry_breg::postgres::managed_schema_fingerprint;
    let legacy_order = scenario != StatisticalSuccessor::PopulationChange;
    let database = TestDatabase::create(4).await;
    let mut source = statistics_registry_source();
    source["package"] = json!({"sourceRevision":"statistics-definition-test"});
    if legacy_order {
        source["recordTypes"]["record"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": "owner", "type": "reference", "target": "record", "classification": "internal"
            }));
        for profile in ["analyst", "analyst-wide", "publisher"] {
            source["accessProfiles"][profile]["permissions"]["records"][0]["readableFields"]
                .as_array_mut()
                .unwrap()
                .push(json!("owner"));
        }
        source["statisticalDatasets"]["records-by-category"]["measures"] = json!({
            "parcels": {"type":"count"},
            "owners": {"type":"distinct-count", "field":"owner"}
        });
    }
    let schema = compile_statistics_registry(source.clone());
    let (mut migration, task) = database.connect_migration().await;
    let transaction = migration.transaction().await.unwrap();
    database.provision_policy_roles(&schema).await;
    install_compiled_schema(&transaction, &schema, &database.runtime_role)
        .await
        .unwrap();
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(&schema),
    )
    .await
    .unwrap();
    transaction.rollback().await.unwrap();
    task.abort();
    let make_package = |source: &Value, from: Option<&str>, plan| {
        let legacy = source["statisticalDatasets"]["records-by-category"]
            .get("unit")
            .is_some();
        let prepare = if legacy {
            prepare_historical_statistics_package_for_test
        } else {
            prepare_package
        };
        let prepared = prepare(PackageBuildRequest {
            from_package_digest: from.map(str::to_owned),
            compiler_source_revision: "statistics-definition-test".to_owned(),
            schema_fingerprint: fingerprint.clone(),
            project: PackageSourceFile {
                path: "source/registry.yaml".to_owned(),
                bytes: serde_json::to_vec(source).unwrap(),
            },
            modules: Vec::new(),
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".to_owned(),
                bytes: br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: population
    steps:
      - id: empty
        entity: record
        accessProfile: publisher
        claims: {principal: package-publisher}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#
                .to_vec(),
            },
            migration_plan: plan,
        })
        .expect("statistical package prepares");
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("package");
        prepared.publish_to_directory(&path).unwrap();
        let context = PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        };
        let verified = load_package(&path, &context).unwrap();
        if legacy {
            let predecessor = load_predecessor_package(&path, &context).unwrap();
            assert_eq!(
                predecessor.migration_baseline().statistical_datasets["records-by-category"]
                    .definition_digest,
                verified.registry().statistical_datasets()["records-by-category"].definition_digest,
            );
        }
        verified
    };
    let mut initial_source = source.clone();
    if legacy_order {
        let dataset = initial_source["statisticalDatasets"]["records-by-category"]
            .as_object_mut()
            .unwrap();
        let unit = dataset.remove("recordType").unwrap();
        dataset.insert("unit".to_owned(), unit);
        let mut measures = vec![
            json!({"id":"owners", "type":"distinct-count", "field":"owner"}),
            json!({"id":"parcels", "type":"count"}),
        ];
        if scenario != StatisticalSuccessor::LegacySorted {
            measures.reverse();
        }
        dataset.insert("measures".to_owned(), json!(measures));
    }
    let initial = make_package(
        &initial_source,
        None,
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let prior = initial.registry().clone();
    async fn apply(
        database: &TestDatabase,
        package: &registry_breg::package::VerifiedPackage,
        precondition: ApplyPrecondition<'_>,
    ) -> registry_breg::postgres::ExpectedRegistryIdentity {
        database.provision_policy_roles(package.registry()).await;
        apply_verified_package(ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            package,
            ActivationDeployment::new("local", "statistics-definition-test", DATABASE_ID),
            precondition,
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(5), Duration::from_secs(60)).unwrap(),
            database.activation_audit(),
        ))
        .await
        .expect("statistics package applies")
    }
    let active = apply(&database, &initial, ApplyPrecondition::InitialActivation).await;
    let pool = database.runtime_config.build_pool().unwrap();
    let lock_key = RegistryLockKey::derive(PACKAGE_ID)
        .unwrap()
        .for_posture(initial.posture());
    let today = Utc::now().date_naive();
    let prior_date = today
        .with_day(1)
        .unwrap()
        .checked_sub_days(Days::new(1))
        .unwrap();
    let period = month_code(prior_date);
    seed_records(&pool, lock_key, &active, &prior, today, prior_date).await;
    let make_app = |registry: Arc<registry_breg::CompiledRegistry>, identity| {
        statistics_router(
            pool.clone(),
            registry,
            identity,
            lock_key,
            database
                .audit(AuditProfile::production_from_secret_bytes(vec![0x79; 32].into()).unwrap()),
            Arc::new(std::sync::Mutex::new(Vec::new())),
            None,
        )
    };
    async fn plan_for(
        database: &TestDatabase,
        package: &registry_breg::package::VerifiedPackage,
        current: &registry_breg::postgres::ExpectedRegistryIdentity,
    ) -> registry_breg::migration::ActivationPlan {
        plan_verified_package(ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            package,
            ActivationDeployment::new("local", "statistics-definition-test", DATABASE_ID),
            ApplyPrecondition::Successor { current },
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(5), Duration::from_secs(60)).unwrap(),
        ))
        .await
        .expect("statistics successor plans")
    }
    let successor_for =
        |source: &Value, current: &registry_breg::postgres::ExpectedRegistryIdentity, prior| {
            make_package(
                source,
                Some(&current.package_digest),
                PackageMigrationPlanInput::Successor {
                    prior_registry: Box::new(prior),
                },
            )
        };
    let mut changed_source = source.clone();
    if !legacy_order {
        changed_source["statisticalDatasets"]["records-by-category"]["population"] =
            json!({"field": "active", "equals": false});
    }
    if scenario == StatisticalSuccessor::LegacySorted {
        // Make the successor an observable metadata change while keeping its definition.
        changed_source["statisticalDatasets"]["records-by-category"]["label"] =
            json!("Records by category");
    }
    let empty_series = successor_for(&changed_source, &active, prior.clone());
    assert!(plan_for(&database, &empty_series, &active)
        .await
        .statistical_release_impacts
        .is_empty());

    let app = make_app(Arc::new(prior.clone()), active.clone());
    let old = publish(
        &app,
        &period,
        "definition-old",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(old.status(), StatusCode::CREATED);
    let old = body_json(old).await;
    let old_bytes: Vec<u8> = database
        .admin
        .query_one(
            "SELECT document FROM registry_internal.registry_statistical_release_contents",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let (active, app, presentation) = if legacy_order {
        assert_eq!(
            prior.statistical_datasets()["records-by-category"].measures[0].id(),
            if scenario == StatisticalSuccessor::LegacySorted {
                "owners"
            } else {
                "parcels"
            }
        );
        (active, app, prior.clone())
    } else {
        source["statisticalDatasets"]["records-by-category"]["measures"] =
            json!({"count": {"type":"count", "label":"Records"}});
        source["statisticalDatasets"]["records-by-category"]["label"] =
            json!("Records by category");
        let presentation = compile_statistics_registry(source.clone());
        let display_successor = successor_for(&source, &active, prior.clone());
        assert!(plan_for(&database, &display_successor, &active)
            .await
            .statistical_release_impacts
            .is_empty());
        let active = apply(
            &database,
            &display_successor,
            ApplyPrecondition::Successor { current: &active },
        )
        .await;
        let app = make_app(Arc::new(presentation.clone()), active.clone());
        let metadata = send(
            &app,
            Method::GET,
            "/v1/registry?accessProfile=reader",
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(metadata.status(), StatusCode::OK);
        let metadata = body_json(metadata).await;
        let dataset = &metadata["statisticalDatasets"][0];
        assert_eq!(dataset["display"]["label"], "Records by category");
        assert_eq!(dataset["measures"][0]["display"]["label"], "Records");
        assert!(metadata["recordTypes"].as_array().unwrap().is_empty());
        let denied = send(
            &app,
            Method::GET,
            "/v1/registry?accessProfile=seed",
            Some(claims("seed", false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
        changed_source["statisticalDatasets"]["records-by-category"]["label"] =
            source["statisticalDatasets"]["records-by-category"]["label"].clone();
        changed_source["statisticalDatasets"]["records-by-category"]["measures"] =
            source["statisticalDatasets"]["records-by-category"]["measures"].clone();
        (active, app, presentation)
    };
    let candidate = compile_statistics_registry(changed_source.clone());
    let candidate_digest =
        &candidate.statistical_datasets()["records-by-category"].definition_digest;
    let successor = successor_for(&changed_source, &active, presentation);
    if scenario == StatisticalSuccessor::Withdrawn {
        assert_ne!(old["definitionDigest"], *candidate_digest);
        let withdrawal = withdraw(
            &app,
            &period,
            1,
            "withdraw-before-plan",
            claims("publisher", false),
        )
        .await;
        assert_eq!(withdrawal.status(), StatusCode::OK);
        let withdrawn = send(
            &app,
            Method::GET,
            &format!("/v1/statistics/records-by-category/releases/{period}/versions/1?accessProfile=reader"),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        ).await;
        assert_eq!(withdrawn.status(), StatusCode::GONE);
        assert!(plan_for(&database, &successor, &active)
            .await
            .statistical_release_impacts
            .is_empty());
        drop(app);
        drop(pool);
        database.cleanup().await;
        return;
    }
    let plan = plan_for(&database, &successor, &active).await;
    if scenario == StatisticalSuccessor::LegacySorted {
        assert_eq!(old["definitionDigest"], *candidate_digest);
        assert!(plan.statistical_release_impacts.is_empty());
        let next = apply(
            &database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
        )
        .await;
        assert_ne!(next.activation_id, active.activation_id);
        let successor_app = make_app(Arc::new(candidate), next);
        assert_release_bytes(&successor_app, &period, &old_bytes).await;
        drop(successor_app);
        drop(app);
        drop(pool);
        database.cleanup().await;
        return;
    }
    assert_ne!(old["definitionDigest"], *candidate_digest);
    let [impact] = plan.statistical_release_impacts.as_slice() else {
        panic!("one retained series should be affected: {plan:?}");
    };
    assert_eq!(impact.dataset_id, "records-by-category");
    assert_eq!(impact.old_definition_digest, old["definitionDigest"]);
    assert_eq!(
        impact.candidate_definition_digest,
        candidate.statistical_datasets()["records-by-category"].definition_digest
    );

    // A plan made before the release was published does not name the series,
    // so an apply that expects the state of that plan refuses.
    let mut before_the_release = plan.clone();
    before_the_release.statistical_release_impacts.clear();
    database.provision_policy_roles(successor.registry()).await;
    let refused = apply_verified_package(
        ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            &successor,
            ActivationDeployment::new("local", "statistics-definition-test", DATABASE_ID),
            ApplyPrecondition::Successor { current: &active },
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(5), Duration::from_secs(60)).unwrap(),
            database.activation_audit(),
        )
        .with_expected_plan(&before_the_release),
    )
    .await;
    assert_eq!(
        refused,
        Err(registry_breg::migration::MigrationError::PlanOutdated)
    );

    assert_release_bytes(&app, &period, &old_bytes).await;
    let next = apply(
        &database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
    )
    .await;
    assert_ne!(next.activation_id, active.activation_id);
    let app = make_app(Arc::new(candidate), next);
    let hidden = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{period}/versions/1?accessProfile=reader"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
    let latest = send(
        &app,
        Method::GET,
        &format!("/v1/statistics/records-by-category/releases/{period}?accessProfile=reader"),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(latest.status(), StatusCode::NOT_FOUND);
    // Activating the successor keeps the earlier series' stored bytes intact,
    // and a protected dataset refuses to publish that period under the new
    // series until the earlier release is withdrawn.
    let retained: Vec<u8> = database
        .admin
        .query_one(
            "SELECT document FROM registry_internal.registry_statistical_release_contents WHERE release_version = 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(retained, old_bytes);
    let blocked = publish(
        &app,
        &period,
        "definition-new-blocked",
        "provisional",
        claims("publisher", false),
    )
    .await;
    assert_eq!(blocked.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body_json(blocked).await["refusalCode"],
        "period-served-by-earlier-series"
    );
    let withdrawn = withdraw(
        &app,
        &period,
        1,
        "definition-withdraw-old",
        claims("publisher", false),
    )
    .await;
    assert_eq!(withdrawn.status(), StatusCode::OK);
    let new = publish(
        &app,
        &period,
        "definition-new",
        "provisional",
        claims("publisher", false),
    )
    .await;
    assert_eq!(new.status(), StatusCode::CREATED);
    let new = body_json(new).await;
    assert_eq!(new["status"], "provisional");
    // Stored version keys remain monotonic across definitions; series visibility is definition-specific.
    assert_eq!(new["version"], 2);
    assert_ne!(old["definitionDigest"], new["definitionDigest"]);
    let listing = send(
        &app,
        Method::GET,
        "/v1/statistics/records-by-category/releases?accessProfile=reader",
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(listing.status(), StatusCode::OK);
    let listing = body_json(listing).await;
    assert_eq!(listing["items"].as_array().unwrap().len(), 1);
    assert_eq!(listing["items"][0]["version"], 2);
    drop(app);
    drop(pool);
    database.cleanup().await;
}

async fn assert_release_bytes(app: &axum::Router, period: &str, old_bytes: &[u8]) {
    for suffix in ["/versions/1", ""] {
        let response = send(
            app,
            Method::GET,
            &format!(
                "/v1/statistics/records-by-category/releases/{period}{suffix}?accessProfile=reader"
            ),
            Some(claims("reader", false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_bytes(response).await, old_bytes);
    }
}

/// A fixture of the default dataset for the dry run: the database, the router and
/// the prior (ended) period with seven records, six in `a` and one in `b`.
async fn dry_run_fixture(source: Value, label: &str) -> (TestDatabase, axum::Router, String) {
    dry_run_fixture_with(source, label, default_seed_rows).await
}

async fn dry_run_fixture_with(
    source: Value,
    label: &str,
    rows: fn(NaiveDate, NaiveDate) -> Vec<SeedRow>,
) -> (TestDatabase, axum::Router, String) {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compile_statistics_registry(source));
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
            label,
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let prior_date = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    seed_rows(
        &pool,
        lock_key,
        &identity,
        &compiled,
        &rows(today, prior_date),
    )
    .await;
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x72; 32].into())
            .expect("audit profile is keyed"),
    );
    let app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        audit,
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    (database, app, month_code(prior_date))
}

async fn dry_run(
    app: &axum::Router,
    period: &str,
    profile: &str,
    claims: VerifiedRequestClaims,
) -> Response<Body> {
    send(
        app,
        Method::POST,
        &format!(
            "/v1/statistics/records-by-category/releases/{period}/versions:dry-run?accessProfile={profile}"
        ),
        Some(claims),
        &[("content-type", "application/json")],
        serde_json::to_vec(&json!({"status":"final"})).expect("dry-run body serializes"),
    )
    .await
}

async fn release_versions(app: &axum::Router) -> Value {
    let listed = send(
        app,
        Method::GET,
        "/v1/statistics/records-by-category/releases?accessProfile=reader",
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    body_json(listed).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dry_run_reports_minimum_count_suppressions_and_stores_nothing() {
    let (database, app, period) =
        dry_run_fixture(statistics_registry_source(), "package-statistics-dry-run-1").await;

    let dry = dry_run(&app, &period, "publisher", claims("publisher", false)).await;
    assert_eq!(dry.status(), StatusCode::OK);
    assert_eq!(dry.headers()["content-type"], "application/json");
    assert!(dry.headers().contains_key("repr-digest"));
    for absent in ["etag", "location", "link"] {
        assert!(!dry.headers().contains_key(absent), "{absent}");
    }
    let body = body_json(dry).await;
    let document = &body["document"];
    assert_eq!(document["release"]["version"], 1);
    assert_eq!(document["release"]["period"], period);
    // `a` has six records and rounds to 5; `b` has one and is withheld.
    assert_eq!(
        category_cells(document, &period),
        json!([
            ["a", 5, "rounded"],
            ["b", null, "suppressed"],
            ["_T", 5, "rounded"]
        ])
    );
    let withheld = statistics_tables::table_cells(document, "category")
        .iter()
        .position(|cell| cell["dimensions"]["category"] == "b")
        .expect("the b cell exists");
    assert_eq!(
        body["suppressions"],
        json!([{"table": "category", "cell": withheld, "reason": "minimum-count"}])
    );

    // Nothing is stored and no version is reserved.
    assert_eq!(
        release_versions(&app).await["items"]
            .as_array()
            .expect("release items")
            .len(),
        0
    );
    let published = publish(
        &app,
        &period,
        "after-dry-run",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    assert_eq!(body_json(published).await["version"], 1);

    // A dry run reads no Idempotency-Key and replays nothing: the same request
    // answers again, now with the version a publication would take.
    let again = dry_run(&app, &period, "publisher", claims("publisher", false)).await;
    assert_eq!(again.status(), StatusCode::OK);
    assert_eq!(body_json(again).await["document"]["release"]["version"], 2);

    // The audit holds one terminal entry per dry run, the period in clear.
    let dry_runs: Vec<Value> = database
        .audit_records()
        .into_iter()
        .filter(|record| {
            record["operationId"] == "statistics.records-by-category.dry-run-release"
                && record["phase"] == "terminal"
        })
        .collect();
    assert_eq!(dry_runs.len(), 2, "{dry_runs:?}");
    assert_eq!(dry_runs[0]["outcome"], "returned");
    assert_eq!(dry_runs[0]["resultCount"], 3);
    assert_eq!(dry_runs[0]["periodFrom"], period);
    assert_eq!(dry_runs[0]["periodTo"], period);
    assert!(dry_runs[0].get("cells").is_none());

    assert_statistical_body_refusals(
        &database,
        &app,
        &format!("/v1/statistics/records-by-category/releases/{period}/versions:dry-run"),
        "statistics.records-by-category.dry-run-release",
        ("status", "final"),
        None,
    )
    .await;
    assert_eq!(
        release_row_count(&database, "registry_statistical_release_versions").await,
        1
    );
    assert_eq!(
        release_versions(&app).await["items"]
            .as_array()
            .expect("release items")
            .len(),
        1
    );
    database.assert_every_audit_request_answered_once();
    let audit_text = serde_json::to_string(&database.audit_entries()).expect("audit serializes");
    assert!(!audit_text.contains(PRINCIPAL_CANARY));
    database.cleanup().await;
}

/// The prior month: three `a`, at the floor, and two `b`, below it; `c` has
/// none.
fn threshold_seed_rows(_today: NaiveDate, prior: NaiveDate) -> Vec<SeedRow> {
    vec![
        (
            "00000000-0000-4000-8000-000000000101",
            true,
            "a",
            prior,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000102",
            true,
            "a",
            prior,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000103",
            true,
            "a",
            prior,
            "south",
        ),
        (
            "00000000-0000-4000-8000-000000000104",
            true,
            "b",
            prior,
            "north",
        ),
        (
            "00000000-0000-4000-8000-000000000105",
            true,
            "b",
            prior,
            "south",
        ),
    ]
}

/// At the authored floor of three a count of three is published and a count
/// of two is withheld. A rounding base above twice the minimum, admitted with
/// a finding, rounds the published three to zero, which the release marks
/// `rounded` where a true zero stays `exact`. The stored release reads back
/// byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_minimum_count_of_three_publishes_the_threshold_and_marks_a_rounded_zero() {
    let mut source = statistics_registry_source();
    source["vocabularies"]["category"]["values"] = json!(["a", "b", "c"]);
    source["statisticalDatasets"]["records-by-category"]["disclosure"] = json!({
        "type":"minimum-count-and-rounding","minimumCount":3,"roundingBase":7,
        "contributor":{"type":"each-record"}
    });
    let compiled = compile_statistics_registry(source.clone());
    assert!(
        compiled
            .findings()
            .iter()
            .any(|finding| finding.code
                == "breg.statistical-dataset.disclosure-rounding-hides-counts")
    );
    let (database, app, period) = dry_run_fixture_with(
        source,
        "package-statistics-threshold-1",
        threshold_seed_rows,
    )
    .await;

    let published = publish(
        &app,
        &period,
        "threshold-final",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let header = body_json(published).await;
    let path = format!(
        "/v1/statistics/records-by-category/releases/{period}/versions/{}?accessProfile=reader",
        header["version"]
    );
    let read = send(
        &app,
        Method::GET,
        &path,
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(read.status(), StatusCode::OK);
    let digest = read.headers()["repr-digest"].clone();
    let bytes = body_bytes(read).await;
    let document: Value = serde_json::from_slice(&bytes).expect("release is JSON");
    assert_eq!(
        document["disclosure"],
        json!({
            "method":"minimum-count-and-rounding","minimumCount":3,"roundingBase":7,
            "roundingRule":"nearest-multiple-halves-up","totals":"rounded-independently",
            "contributor":{"type":"each-record"}
        })
    );
    // Three is published (rounded to zero), two is withheld, the empty `c`
    // is a true zero, and the total of five rounds to seven.
    assert_eq!(
        category_cells(&document, &period),
        json!([
            ["a", 0, "rounded"],
            ["b", null, "suppressed"],
            ["c", 0, "exact"],
            ["_T", 7, "rounded"]
        ])
    );
    let sha = registry_breg::statistics::sha256_hex(&bytes);
    assert_eq!(header["contentDigest"], format!("sha256:{sha}"));
    // The stored bytes read back unchanged.
    let again = send(
        &app,
        Method::GET,
        &path,
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(again.headers()["repr-digest"], digest);
    assert_eq!(body_bytes(again).await, bytes);
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dry_run_of_an_exact_public_values_dataset_reports_no_suppressions() {
    let mut source = statistics_registry_source();
    source["statisticalDatasets"]["records-by-category"]["disclosure"] =
        json!({"type":"exact-public-values"});
    for field in source["recordTypes"]["record"]["fields"]
        .as_array_mut()
        .unwrap()
    {
        field["classification"] = json!("public");
    }
    source["recordTypes"]["record"]["classification"] = json!("public");
    let (database, app, period) = dry_run_fixture(source, "package-statistics-dry-run-2").await;
    let dry = dry_run(&app, &period, "publisher", claims("publisher", false)).await;
    assert_eq!(dry.status(), StatusCode::OK);
    let body = body_json(dry).await;
    assert_eq!(body["suppressions"], json!([]));
    assert_eq!(
        category_cells(&body["document"], &period),
        json!([["a", 6, "exact"], ["b", 1, "exact"], ["_T", 7, "exact"]])
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dry_run_is_unavailable_to_a_reader_and_a_live_analyst() {
    let (database, app, period) =
        dry_run_fixture(statistics_registry_source(), "package-statistics-dry-run-3").await;
    for profile in ["reader", "analyst"] {
        let refused = dry_run(&app, &period, profile, claims(profile, false)).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{profile}");
    }
    database.cleanup().await;
}

fn compiled_registry() -> registry_breg::CompiledRegistry {
    compile_statistics_registry(statistics_registry_source())
}

fn quarterly_registry() -> registry_breg::CompiledRegistry {
    let mut source = statistics_registry_source();
    source["statisticalDatasets"]["records-by-category"]["period"]["granularity"] =
        json!("quarter");
    source["statisticalDatasets"]["records-by-category"]["period"]["firstPeriod"] =
        json!("2025-Q1");
    compile_statistics_registry(source)
}

fn statistics_registry_source() -> Value {
    json!({"datasets":{"statistics-http": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{"id":"statistics-http-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://statistics.example.test","timezone":"UTC"},
        "recordTypes":{"record": {"primaryDataset":"statistics-http","route":"records","mutationMode":"mutable",
            "accessLog":{"subjectField":"subject"},
            "fields":[
                {"id":"subject","type":"string","maximumLength":128,"required":true,"classification":"internal"},
                {"id":"active","type":"boolean","required":true,"classification":"internal"},
                {"id":"category","type":"vocabulary-code","vocabulary":"category","required":true,"classification":"internal"},
                {"id":"event-date","type":"date","required":true,"classification":"internal"},
                {"id":"jurisdiction","type":"vocabulary-code","vocabulary":"jurisdiction","required":true,"classification":"internal"}
            ]
        }},
        "accessProfiles":{
            "analyst": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
                "recordType":"record","operations":["list"],
                "readableFields":["subject","active","category","event-date","jurisdiction"],
                "filterableFields":["subject","active","category","event-date","jurisdiction"],"allowCount":true,
                "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdictions","operator":"in"}]
            }],"datasets":[{"dataset":"records-by-category","operations":["read-live","read-releases"]}]}},
            "analyst-wide": {"principalClaim":"principal","requiredScopes":["statistics.wide"],"permissions":{"records":[{
                "recordType":"record","operations":["list"],
                "readableFields":["subject","active","category","event-date","jurisdiction"],
                "filterableFields":["subject","active","category","event-date","jurisdiction"],"allowCount":true,"rowBoundaries":"unrestricted"
            }],"datasets":[{"dataset":"records-by-category","operations":["read-live","read-releases"]}]}},
            "publisher": {"principalClaim":"principal","requiredScopes":["statistics.publish"],"permissions":{"records":[{
                "recordType":"record","operations":["list"],
                "readableFields":["subject","active","category","event-date","jurisdiction"],
                "filterableFields":["subject","active","category","event-date","jurisdiction"],"allowCount":true,"rowBoundaries":"unrestricted"
            }],"datasets":[{"dataset":"records-by-category","operations":["publish","read-releases"]}]}},
            "seed": {"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{"records":[{
                "recordType":"record","operations":["create"],
                "writableFields":["subject","active","category","event-date","jurisdiction"],"rowBoundaries":"unrestricted"
            }]}},
            "reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{
                "datasets":[
                    {"dataset":"records-by-category","operations":["read-releases"]}
                ]
            }}
        },
        "vocabularies":{"category": {"values":["a","b"]}, "jurisdiction": {"values":["north","south"]}},
        "statisticalDatasets":{"records-by-category": {"recordType":"record","population":{"field":"active","equals":true},
            "period":{"type":"flow","field":"event-date","granularity":"month","firstPeriod":"2025-01"},
            "dimensions":["category"],"disclosure":{"type":"minimum-count-and-rounding","minimumCount":5,"roundingBase":5,"contributor":{"type":"each-record"}}
        }}
    })
}

fn compile_statistics_registry(source: Value) -> registry_breg::CompiledRegistry {
    let bytes = serde_json::to_vec(&source).expect("fixture serializes");
    let project = parse_project_json(&bytes).expect("fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles")
}

fn cap_registry() -> registry_breg::CompiledRegistry {
    let codes = (0..50)
        .map(|value| format!("c{value:02}"))
        .collect::<Vec<_>>();
    let source = json!({"datasets":{"statistics-caps": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{"id":"statistics-cap-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://statistics-caps.example.test","timezone":"UTC"},
        "recordTypes":{"record": {"primaryDataset":"statistics-caps","route":"records","mutationMode":"mutable",
            "fields":[
                {"id":"active","type":"boolean","required":true,"classification":"internal"},
                {"id":"category","type":"vocabulary-code","vocabulary":"category","required":true,"classification":"internal"},
                {"id":"event-date","type":"date","required":true,"classification":"internal"}
            ]
        }},
        "accessProfiles":{
            "analyst": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
                "recordType":"record","operations":["list"],"readableFields":["active","category","event-date"],
                "filterableFields":["active","category","event-date"],"allowCount":true,"rowBoundaries":"unrestricted"
            }],"datasets":[{"dataset":"daily-by-category","operations":["read-live","read-releases"]}]}},
            "publisher": {"principalClaim":"principal","requiredScopes":["statistics.publish"],"permissions":{"records":[{
                "recordType":"record","operations":["list"],"readableFields":["active","category","event-date"],
                "filterableFields":["active","category","event-date"],"allowCount":true,"rowBoundaries":"unrestricted"
            }],"datasets":[{"dataset":"daily-by-category","operations":["publish","read-releases"]}]}},
            "reader": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{
                "datasets":[
                    {"dataset":"daily-by-category","operations":["read-releases"]}
                ]
            }}
        },
        "vocabularies":{"category": {"values":codes}},
        "statisticalDatasets":{"daily-by-category": {"recordType":"record","population":{"field":"active","equals":true},
            "period":{"type":"flow","field":"event-date","granularity":"day","firstPeriod":"2025-01-01"},
            "dimensions":["category"],"disclosure":{"type":"minimum-count-and-rounding","minimumCount":5,"roundingBase":5,"contributor":{"type":"each-record"}}
        }}
    });
    let bytes = serde_json::to_vec(&source).expect("cap fixture serializes");
    let project = parse_project_json(&bytes).expect("cap fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("cap fixture compiles")
}

fn claims(profile: &str, boundaries: bool) -> VerifiedRequestClaims {
    let mut values = BTreeMap::new();
    if boundaries {
        values.insert(
            "jurisdictions".to_owned(),
            VerifiedClaimValue::direct_string_set(["north"])
                .expect("boundary claim is a verified string set"),
        );
    }
    VerifiedRequestClaims::authenticated(
        "principal",
        PRINCIPAL_CANARY,
        match profile {
            "publisher" => BTreeSet::from(["statistics.publish".to_owned()]),
            "analyst-wide" => BTreeSet::from(["statistics.wide".to_owned()]),
            _ => BTreeSet::new(),
        },
        None,
        values,
    )
    .unwrap_or_else(|_| panic!("{profile} claims are valid"))
}

async fn publish(
    app: &axum::Router,
    period: &str,
    key: &str,
    status: &str,
    claims: VerifiedRequestClaims,
) -> Response<Body> {
    send(
        app,
        Method::POST,
        &format!(
            "/v1/statistics/records-by-category/releases/{period}/versions?accessProfile=publisher"
        ),
        Some(claims),
        &[
            ("accept", "text/csv;q=1,application/json;q=0.5"),
            ("content-type", "application/json"),
            ("idempotency-key", key),
        ],
        serde_json::to_vec(&json!({"status":status})).expect("publish body serializes"),
    )
    .await
}

async fn withdraw(
    app: &axum::Router,
    period: &str,
    version: u64,
    key: &str,
    claims: VerifiedRequestClaims,
) -> Response<Body> {
    send(
        app,
        Method::POST,
        &format!(
            "/v1/statistics/records-by-category/releases/{period}/versions/{version}/withdrawal?accessProfile=publisher"
        ),
        Some(claims),
        &[("accept", "text/csv;q=1,application/json;q=0.5"), ("content-type", "application/json"), ("idempotency-key", key)],
        serde_json::to_vec(&json!({"reason":"source-data-error"}))
            .expect("withdrawal body serializes"),
    )
    .await
}

async fn assert_problem(
    case: &str,
    response: Response<Body>,
    expected: (StatusCode, &str, Option<&str>),
    canaries: &[&str],
) {
    let (status, code, field_path) = expected;
    let detail = match code {
        "request.invalid" => "The request is invalid.",
        "query.invalid" => "The query request is invalid.",
        "unsupported.media-type" => "The request media type is not supported.",
        "profile.not-authorized" => "No access profile admits this caller for this request.",
        _ => unreachable!("unexpected problem code {code}"),
    };
    assert_eq!(response.status(), status, "{case}: status");
    let problem = body_json(response).await;
    assert_eq!(problem["code"].as_str(), Some(code), "{case}: code");
    assert_eq!(problem["detail"].as_str(), Some(detail), "{case}: detail");
    assert_eq!(
        problem.get("fieldPath"),
        field_path.map(Value::from).as_ref(),
        "{case}: fieldPath"
    );
    let rendered = problem.to_string();
    for canary in canaries {
        assert!(!rendered.contains(canary), "{case}: echoed canary");
    }
}

async fn assert_statistical_body_refusals(
    database: &TestDatabase,
    app: &axum::Router,
    base_uri: &str,
    operation_id: &str,
    (field, valid_value): (&str, &str),
    idempotency_key: Option<&str>,
) {
    let before = database.audit_records();
    let pre_io_before = before
        .iter()
        .filter(|r| r["operationId"] == operation_id && r["phase"] == "refusal")
        .count();
    let terminal_before = before
        .iter()
        .filter(|r| {
            r["operationId"] == operation_id
                && r["phase"] == "terminal"
                && r["outcome"] == "refused"
        })
        .count();

    let mut json_headers = vec![("content-type", "application/json")];
    let mut text_headers = vec![("content-type", "text/plain")];
    if let Some(key) = idempotency_key {
        json_headers.push(("idempotency-key", key));
        text_headers.push(("idempotency-key", key));
    }
    let text_only = [("content-type", "text/plain")];
    let query_canaries = ["unknownQueryKeyCanary", "unknown-query-value-canary"];
    let mut audit_canaries = query_canaries.to_vec();

    type PrecedenceCase<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a [(&'a str, &'a str)],
        (StatusCode, &'a str, Option<&'a str>),
    );
    let mut precedence: Vec<PrecedenceCase<'_>> = vec![
        (
            "unauthorized precedes body",
            "?accessProfile=reader",
            "reader",
            &json_headers,
            (StatusCode::FORBIDDEN, "profile.not-authorized", None),
        ),
        (
            "query precedes headers and body",
            "?accessProfile=publisher&unknownQueryKeyCanary=unknown-query-value-canary",
            "publisher",
            &text_only,
            (StatusCode::BAD_REQUEST, "query.invalid", Some("query")),
        ),
        (
            "media type precedes body",
            "?accessProfile=publisher",
            "publisher",
            &text_headers,
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported.media-type",
                None,
            ),
        ),
    ];
    if idempotency_key.is_some() {
        precedence.insert(
            2,
            (
                "idempotency key precedes media type and body",
                "?accessProfile=publisher",
                "publisher",
                &text_only,
                (
                    StatusCode::BAD_REQUEST,
                    "request.invalid",
                    Some("Idempotency-Key"),
                ),
            ),
        );
    }
    for (label, query, profile, headers, expected) in precedence {
        let uri = format!("{base_uri}{query}");
        let response = send(
            app,
            Method::POST,
            &uri,
            Some(claims(profile, false)),
            headers,
            b"{}".to_vec(),
        )
        .await;
        let canaries: &[&str] = if expected.1 == "query.invalid" {
            &query_canaries
        } else {
            &[]
        };
        assert_problem(label, response, expected, canaries).await;
    }

    let field_path = format!("/{field}");
    let oversized = format!(r#"{{"{field}":"{}"}}"#, "oversized-body-canary".repeat(200));
    type BodyCase<'a> = (&'a str, Vec<u8>, Option<&'a str>, &'a [&'a str]);
    let body_cases: [BodyCase<'_>; 11] = [
        ("empty object", b"{}".to_vec(), Some(&field_path), &[]),
        (
            "invalid string",
            format!(r#"{{"{field}":"invalid-member-canary"}}"#).into_bytes(),
            Some(&field_path),
            &["invalid-member-canary"],
        ),
        (
            "non-string",
            format!(r#"{{"{field}":123}}"#).into_bytes(),
            Some(&field_path),
            &[],
        ),
        (
            "null",
            format!(r#"{{"{field}":null}}"#).into_bytes(),
            Some(&field_path),
            &[],
        ),
        (
            "nested object",
            format!(r#"{{"{field}":{{"nestedKeyCanary":"nested-value-canary"}}}}"#).into_bytes(),
            Some(&field_path),
            &["nestedKeyCanary", "nested-value-canary"],
        ),
        (
            "malformed json",
            format!(r#"{{"{field}":"bad-json-canary""#).into_bytes(),
            None,
            &["bad-json-canary"],
        ),
        (
            "non-object root",
            serde_json::to_vec(&json!(["array-root-canary"])).unwrap(),
            None,
            &["array-root-canary"],
        ),
        (
            "oversized body",
            oversized.into_bytes(),
            None,
            &["oversized-body-canary"],
        ),
        (
            "unknown key instead of required member",
            br#"{"unknownKeyCanary":"unknown-value-canary"}"#.to_vec(),
            None,
            &["unknownKeyCanary", "unknown-value-canary"],
        ),
        (
            "extra key precedes invalid member",
            format!(
                r#"{{"{field}":"invalid-member-canary","extraKeyCanary":"extra-value-canary"}}"#
            )
            .into_bytes(),
            None,
            &[
                "invalid-member-canary",
                "extraKeyCanary",
                "extra-value-canary",
            ],
        ),
        (
            "extra key",
            format!(r#"{{"{field}":"{valid_value}","extraKeyCanary":"extra-value-canary"}}"#)
                .into_bytes(),
            None,
            &["extraKeyCanary", "extra-value-canary"],
        ),
    ];
    let expected_terminal = body_cases.len() + 1 + usize::from(idempotency_key.is_some());
    let publisher_uri = format!("{base_uri}?accessProfile=publisher");
    for (label, body, expected_field_path, canaries) in body_cases {
        let response = send(
            app,
            Method::POST,
            &publisher_uri,
            Some(claims("publisher", false)),
            &json_headers,
            body,
        )
        .await;
        assert_problem(
            label,
            response,
            (
                StatusCode::BAD_REQUEST,
                "request.invalid",
                expected_field_path,
            ),
            canaries,
        )
        .await;
        audit_canaries.extend_from_slice(canaries);
    }

    let after = database.audit_records();
    let pre_io_after = after
        .iter()
        .filter(|r| r["operationId"] == operation_id && r["phase"] == "refusal")
        .count();
    assert_eq!(pre_io_after, pre_io_before + 2, "{operation_id}");
    let terminal_refusals: Vec<&Value> = after
        .iter()
        .filter(|r| {
            r["operationId"] == operation_id
                && r["phase"] == "terminal"
                && r["outcome"] == "refused"
        })
        .collect();
    assert_eq!(
        terminal_refusals.len(),
        terminal_before + expected_terminal,
        "{operation_id}"
    );
    for record in &terminal_refusals[terminal_before..] {
        assert_eq!(record["resultCount"], 0, "{operation_id}: resultCount");
        assert!(record.get("cells").is_none(), "{operation_id}: cells");
        assert!(
            record.get("contentDigest").is_none(),
            "{operation_id}: contentDigest"
        );
    }

    let audit_text = serde_json::to_string(&database.audit_entries()).expect("audit serializes");
    for canary in audit_canaries {
        assert!(
            !audit_text.contains(canary),
            "{operation_id}: audit journal echoed canary"
        );
    }
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    claims: Option<VerifiedRequestClaims>,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Response<Body> {
    send_with_deadline(app, method, uri, claims, headers, body, None).await
}

async fn send_with_deadline(
    app: &axum::Router,
    method: Method,
    uri: &str,
    claims: Option<VerifiedRequestClaims>,
    headers: &[(&str, &str)],
    body: Vec<u8>,
    deadline: Option<tokio::time::Instant>,
) -> Response<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(
            HeaderName::from_bytes(name.as_bytes()).expect("header name is valid"),
            *value,
        );
    }
    let mut request = builder.body(Body::from(body)).expect("request builds");
    if let Some(claims) = claims {
        request.extensions_mut().insert(claims);
    }
    if let Some(deadline) = deadline {
        set_request_deadline_for_test(&mut request, deadline);
    }
    let mut app = app.clone();
    app.call(request).await.expect("router returns a response")
}

async fn body_bytes(response: Response<Body>) -> Vec<u8> {
    to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("response body reads")
        .to_vec()
}

async fn body_json(response: Response<Body>) -> Value {
    serde_json::from_slice(&body_bytes(response).await).expect("response is JSON")
}

fn total_cell(document: &Value, period: &str) -> u64 {
    statistics_tables::total_cells(document)
        .iter()
        .find(|cell| cell["period"] == period)
        .and_then(|cell| cell["value"].as_u64())
        .expect("period total cell is present")
}

/// Each cell of one period as `[category, value, status]`, with the `_total`
/// table appended as `"_T"` for compact comparison.
fn category_cells(document: &Value, period: &str) -> Value {
    let mut rows: Vec<Value> = statistics_tables::table_cells(document, "category")
        .iter()
        .filter(|cell| cell["period"] == period)
        .map(|cell| {
            let code = cell["dimensions"]["category"]
                .as_str()
                .expect("category code");
            assert_ne!(code, "_T", "_T must not appear in cell dimensions: {cell}");
            json!([code, cell["value"], cell["status"]])
        })
        .collect();
    for cell in statistics_tables::total_cells(document)
        .iter()
        .filter(|cell| cell["period"] == period)
    {
        assert_eq!(cell["dimensions"], json!({}));
        rows.push(json!(["_T", cell["value"], cell["status"]]));
    }
    Value::Array(rows)
}

fn month_code(date: NaiveDate) -> String {
    format!("{:04}-{:02}", date.year(), date.month())
}

fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

#[tokio::test]
async fn statistical_live_profile_admission_is_audited() {
    exercise_statistical_profile_admission(false).await;
}

#[tokio::test]
async fn statistical_release_profile_admission_is_audited() {
    exercise_statistical_profile_admission(true).await;
}

async fn exercise_statistical_profile_admission(releases: bool) {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let mut source = statistics_registry_source();
    for (id, profile) in source["accessProfiles"].as_object_mut().unwrap() {
        if id == "analyst" || id == "reader" {
            profile["requiredScopes"] = json!(["statistics.read"]);
            profile["requiredPurposes"] = json!(["statistics"]);
        }
    }
    let compiled = Arc::new(compile_statistics_registry(source));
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
            label: "package-statistics-http-1",
        },
    )
    .await
    .expect("runtime identity and empty history baseline initialize");
    migration_task.abort();

    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let prior_date = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let prior_period = month_code(prior_date);
    seed_records(&pool, lock_key, &identity, &compiled, today, prior_date).await;

    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x72; 32].into())
            .expect("audit profile is keyed"),
    );
    let trace = Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = statistics_router(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        audit,
        trace.clone(),
        None,
    );

    let published = publish(
        &app,
        &prior_period,
        "canary-admission-release",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    trace.lock().unwrap().clear();
    let caller = |scope: &str, purpose: &str| {
        VerifiedRequestClaims::authenticated(
            "principal",
            PRINCIPAL_CANARY,
            BTreeSet::from([scope.to_owned()]),
            Some(purpose.to_owned()),
            BTreeMap::from([(
                "jurisdictions".to_owned(),
                VerifiedClaimValue::direct_string_set(["north"]).unwrap(),
            )]),
        )
        .unwrap()
    };
    let paths = if releases {
        vec![
            "/v1/statistics/records-by-category/releases?accessProfile=reader".to_owned(),
            format!("/v1/statistics/records-by-category/releases:series?accessProfile=reader&from={prior_period}&to={prior_period}"),
            format!("/v1/statistics/records-by-category/releases/{prior_period}?accessProfile=reader"),
            format!("/v1/statistics/records-by-category/releases/{prior_period}/versions/1?accessProfile=reader"),
        ]
    } else {
        vec![format!("/v1/statistics/records-by-category:live?accessProfile=analyst&from={prior_period}&to={prior_period}")]
    };
    for path in &paths {
        for refused in [
            caller("canary-refused-scope", "statistics"),
            caller("statistics.read", "canary-refused-purpose"),
        ] {
            let before = database.audit_records().len();
            let response = send(&app, Method::GET, path, Some(refused), &[], Vec::new()).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_eq!(body_json(response).await["code"], "profile.not-authorized");
            let records = database.audit_records();
            assert_eq!(records.len(), before + 1);
            let refusal = &records[before];
            assert_eq!(refusal["phase"], "refusal");
            assert_eq!(refusal["refusalReason"], "profile_admission");
            assert_eq!(
                refusal["selectedAccessProfile"],
                if releases { "reader" } else { "analyst" }
            );
        }
    }
    for (path, expected_status, expected_code) in [
        (
            "/v1/statistics/records-by-category:live?accessProfile=canary-unknown-profile",
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
        (
            "/v1/statistics/records-by-category:live?accessProfile=reader",
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
        (
            "/v1/statistics/canary-unknown-dataset:live?accessProfile=canary-unknown-profile",
            StatusCode::NOT_FOUND,
            "resource.not-found",
        ),
    ] {
        let before = database.audit_records().len();
        let response = send(
            &app,
            Method::GET,
            path,
            Some(caller("statistics.read", "statistics")),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(response.status(), expected_status);
        assert_eq!(body_json(response).await["code"], expected_code);
        let records = database.audit_records();
        assert_eq!(records.len(), before + 1);
        assert_ne!(
            records[before]["refusalReason"], "profile_admission",
            "unknown or ineligible selectors are not claim refusals"
        );
    }
    assert!(
        trace.lock().unwrap().is_empty(),
        "admission refusals perform no statistical work"
    );
    for path in &paths {
        let response = send(
            &app,
            Method::GET,
            path,
            Some(caller("statistics.read", "statistics")),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "valid claims retain the configured read"
        );
    }
    trace.lock().unwrap().clear();
    // A refused append closes this writer, so fault injection follows valid reads.
    database
        .audit_capture()
        .fail_on(registry_breg::audit::AUDIT_SCHEMA, "refusal");
    let response = send(
        &app,
        Method::GET,
        &paths[0],
        Some(caller("canary-refused-scope", "statistics")),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(trace.lock().unwrap().is_empty());
    let journal = serde_json::to_string(&database.audit_records()).unwrap();
    for canary in [
        PRINCIPAL_CANARY,
        "canary-refused-scope",
        "canary-refused-purpose",
        "canary-unknown-profile",
        "canary-unknown-dataset",
    ] {
        assert!(!journal.contains(canary));
    }
    drop(app);
    drop(pool);
    database.cleanup().await;
}

/// A package v0.60.0 sealed with `minimumCount: 2` stays a readable
/// predecessor: the floor of three binds authored input only, so planning
/// and rehearsal still read the sealed definition. Serving rebuilds the
/// sources with this release's compiler, which refuses two, so the operator
/// re-authors the dataset to three, a new definition digest, and upgrades.
#[cfg(feature = "tooling")]
#[test]
fn a_v060_seal_with_a_minimum_count_of_two_still_loads_as_a_predecessor() {
    use registry_breg::package::{
        load_package, load_predecessor_package, load_predecessor_rehearsal_baseline, PackageError,
        PackageLoadContext,
    };
    use registry_breg::statistics::DisclosureMethod;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v0.60.0-statistics-minimum-two-predecessor/package");
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let read = load_predecessor_package(&root, &context);
    // Only v0.61.0 reads a v0.60.x seal directly; every later release ends in
    // the reader's release refusal.
    if env!("CARGO_PKG_VERSION") != "0.61.0" {
        assert!(
            matches!(
                read,
                Err(PackageError::PredecessorReleaseUnsupported {
                    major: 0,
                    minor: 60,
                    ..
                })
            ),
            "{:?}",
            read.err()
        );
        return;
    }
    let predecessor = read.expect("v0.61.0 reads the v0.60.0 seal");
    assert_eq!(predecessor.compiler_release(), Some("0.60.0"));
    // The seal declares no contributor: it counted Records.
    let sealed = DisclosureMethod::MinimumCountAndRounding {
        minimum_count: 2,
        rounding_base: 2,
        contributor: registry_breg::statistics::Contributor::EachRecord,
    };
    assert_eq!(
        predecessor.migration_baseline().statistical_datasets["entry-counts"].disclosure,
        sealed
    );
    let (_, rehearsal) = load_predecessor_rehearsal_baseline(&root, &context)
        .expect("the sealed predecessor rehearses");
    assert_eq!(
        rehearsal.statistical_datasets()["entry-counts"].disclosure,
        sealed
    );
    assert!(
        load_package(&root, &context).is_err(),
        "serving rebuilds the sources under the authored floor of three"
    );
}

/// The live document without the evaluation instant, which differs between
/// two reads of the same cells.
fn without_evaluated_at(mut document: Value) -> Value {
    if let Some(live) = document.get_mut("live").and_then(Value::as_object_mut) {
        live.remove("evaluatedAt");
    }
    document
}

async fn get_json(app: &axum::Router, uri: &str, claims: VerifiedRequestClaims) -> Value {
    let response = send(app, Method::GET, uri, Some(claims), &[], Vec::new()).await;
    assert_eq!(response.status(), StatusCode::OK, "{uri}");
    body_json(response).await
}

/// The cells of a document's `category` table whose `category` is `code`, in document order.
fn cells_with_category(document: &Value, code: &str) -> Value {
    statistics_tables::table_cells(document, "category")
        .iter()
        .filter(|cell| cell["dimensions"]["category"] == code)
        .cloned()
        .collect()
}

/// Every member but the tables and the echoed selection.
fn outside_the_cells(mut document: Value) -> Value {
    let members = document.as_object_mut().expect("a document is an object");
    members.remove("tables");
    members.remove("selection");
    without_evaluated_at(document)
}

/// A narrow selection answers exactly the matching cells of the full read,
/// suppressed cells included, on a live read and on every release read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cell_selection_answers_exactly_the_matching_cells_of_the_full_read() {
    let (database, app, prior) = dry_run_fixture(
        statistics_registry_source(),
        "package-statistics-selection-1",
    )
    .await;
    let current = month_code(Utc::now().date_naive());
    let live = format!(
        "/v1/statistics/records-by-category:live?accessProfile=analyst-wide&from={prior}&to={current}"
    );
    let full = get_json(&app, &live, claims("analyst-wide", false)).await;
    assert!(full.get("selection").is_none());
    let expected = cells_with_category(&full, "b");
    let selected = get_json(
        &app,
        &format!("{live}&table=category&dimension.category=b"),
        claims("analyst-wide", false),
    )
    .await;
    assert_eq!(
        selected["selection"],
        json!({"table":"category","dimension":{"category":["b"]}})
    );
    assert_eq!(statistics_tables::table_ids(&selected), vec!["category"]);
    assert_eq!(
        Value::Array(statistics_tables::table_cells(&selected, "category").to_vec()),
        expected
    );
    assert_eq!(outside_the_cells(selected), outside_the_cells(full.clone()));

    // A list is echoed in declaration order without repeats.
    let reordered = get_json(
        &app,
        &format!("{live}&table=category&dimension.category=b,a,b"),
        claims("analyst-wide", false),
    )
    .await;
    assert_eq!(
        reordered["selection"],
        json!({"table":"category","dimension":{"category":["a","b"]}})
    );

    // Naming the table, every dimension of the table, and the measure leaves one cell per period.
    let measure = statistics_tables::table_cells(&full, "category")[0]["measure"]
        .as_str()
        .expect("a cell names its measure")
        .to_owned();
    let single = get_json(
        &app,
        &format!("{live}&table=category&measure={measure}&dimension.category=a"),
        claims("analyst-wide", false),
    )
    .await;
    assert_eq!(
        single["selection"],
        json!({"table":"category","measure":[measure],"dimension":{"category":["a"]}})
    );
    assert_eq!(
        Value::Array(statistics_tables::table_cells(&single, "category").to_vec()),
        cells_with_category(&full, "a")
    );
    assert_eq!(statistics_tables::table_cells(&single, "category").len(), 2);

    // `measure=` without `table` applies to every table returned.
    let measure_only = get_json(
        &app,
        &format!("{live}&measure={measure}"),
        claims("analyst-wide", false),
    )
    .await;
    assert_eq!(measure_only["selection"], json!({"measure":[measure]}));
    assert_eq!(
        statistics_tables::table_ids(&measure_only),
        vec!["category", "_total"]
    );
    assert_eq!(measure_only["tables"], full["tables"]);

    // CSV carries the same projection: a header row and one row per cell.
    let csv = send(
        &app,
        Method::GET,
        &format!("{live}&table=category&dimension.category=b"),
        Some(claims("analyst-wide", false)),
        &[("accept", "text/csv")],
        Vec::new(),
    )
    .await;
    assert_eq!(csv.status(), StatusCode::OK);
    assert!(csv.headers()["content-type"]
        .to_str()
        .expect("content type is text")
        .starts_with("text/csv"));
    let csv = String::from_utf8(body_bytes(csv).await).expect("CSV is UTF-8");
    assert_eq!(
        csv.lines().count(),
        expected.as_array().expect("cells").len() + 1,
        "{csv}"
    );

    let published = publish(
        &app,
        &prior,
        "selection-final",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let release_reads = [
        format!("/v1/statistics/records-by-category/releases/{prior}/versions/1?accessProfile=reader"),
        format!("/v1/statistics/records-by-category/releases/{prior}?accessProfile=reader"),
        format!(
            "/v1/statistics/records-by-category/releases:series?accessProfile=reader&from={prior}&to={prior}"
        ),
    ];
    for uri in release_reads {
        let full = get_json(&app, &uri, claims("reader", false)).await;
        let expected = cells_with_category(&full, "b");
        // A release withholds the prior month's single `b`.
        assert!(
            expected
                .as_array()
                .expect("cells")
                .iter()
                .any(|cell| cell["status"] == "suppressed"),
            "{uri}: {expected}"
        );
        let selected = get_json(
            &app,
            &format!("{uri}&table=category&dimension.category=b"),
            claims("reader", false),
        )
        .await;
        assert_eq!(statistics_tables::table_ids(&selected), vec!["category"]);
        assert_eq!(
            Value::Array(statistics_tables::table_cells(&selected, "category").to_vec()),
            expected,
            "{uri}"
        );
        assert_eq!(
            selected["selection"],
            json!({"table":"category","dimension":{"category":["b"]}}),
            "{uri}"
        );
        assert_eq!(
            outside_the_cells(selected),
            outside_the_cells(full),
            "{uri}"
        );
    }

    let version = format!(
        "/v1/statistics/records-by-category/releases/{prior}/versions/1?accessProfile=reader"
    );
    let refusals = [
        (
            format!("{live}&table=category&dimension.zz-canary=a"),
            "analyst-wide",
            "dimension",
        ),
        (
            format!("{live}&dimension.category=a"),
            "analyst-wide",
            "dimension",
        ),
        (
            format!("{live}&table=_total&dimension.category=a"),
            "analyst-wide",
            "dimension",
        ),
        (
            format!("{live}&table=category&dimension.category=zz"),
            "analyst-wide",
            "dimension.category",
        ),
        (
            format!("{live}&table=category&dimension.category=_T"),
            "analyst-wide",
            "dimension.category",
        ),
        (
            format!("{live}&table=category&dimension.category=a&dimension.category=b"),
            "analyst-wide",
            "dimension.category",
        ),
        (
            format!("{live}&measure=zz-measure"),
            "analyst-wide",
            "measure",
        ),
        (
            format!("{version}&table=category&dimension.category=zz"),
            "reader",
            "dimension.category",
        ),
        (
            format!("{version}&table=category&dimension.zz-canary=a"),
            "reader",
            "dimension",
        ),
    ];
    for (uri, profile, field_path) in refusals {
        let response = send(
            &app,
            Method::GET,
            &uri,
            Some(claims(profile, false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_problem(
            &uri,
            response,
            (StatusCode::BAD_REQUEST, "query.invalid", Some(field_path)),
            &["zz-canary", "zz-measure"],
        )
        .await;
    }
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

/// Three statistical datasets over one Record type, plus one the analyst
/// cannot read.
fn batch_registry_source() -> Value {
    let mut source = statistics_registry_source();
    let datasets = source["statisticalDatasets"]
        .as_object_mut()
        .expect("datasets are a map");
    let base = datasets["records-by-category"].clone();
    for (id, dimensions) in [
        ("records-by-jurisdiction", json!(["jurisdiction"])),
        (
            "records-by-category-and-jurisdiction",
            json!(["category", "jurisdiction"]),
        ),
        ("records-withheld", json!(["category"])),
    ] {
        let mut dataset = base.clone();
        dataset["dimensions"] = dimensions;
        datasets.insert(id.to_owned(), dataset);
    }
    let profiles = &mut source["accessProfiles"];
    for id in [
        "records-by-jurisdiction",
        "records-by-category-and-jurisdiction",
    ] {
        profiles["analyst-wide"]["permissions"]["datasets"]
            .as_array_mut()
            .expect("dataset grants are a list")
            .push(json!({"dataset":id,"operations":["read-live"]}));
    }
    profiles["publisher"]["permissions"]["datasets"]
        .as_array_mut()
        .expect("dataset grants are a list")
        .push(json!({"dataset":"records-withheld","operations":["publish","read-releases"]}));
    source
}

async fn batch_read(
    app: &axum::Router,
    claims: VerifiedRequestClaims,
    reads: Value,
) -> Response<Body> {
    send(
        app,
        Method::POST,
        "/v1/statistics:batch-read",
        Some(claims),
        &[("content-type", "application/json")],
        serde_json::to_vec(&json!({ "reads": reads })).expect("batch body serializes"),
    )
    .await
}

/// The operation and outcome of every answered request: a terminal entry, or
/// a refusal journaled before any work.
fn answered_operations(database: &TestDatabase) -> Vec<(String, String)> {
    database
        .audit_records()
        .into_iter()
        .filter(|record| record["phase"] == "terminal" || record["phase"] == "refusal")
        .map(|record| {
            (
                record["operationId"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                record["outcome"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// Every refusal counted under `breg_request_refusals_total`, read through the
/// metrics router the way an operator scrape does. The recorder is
/// process-wide, so a test asserts a rise of at least what it caused.
async fn refusals_total() -> u64 {
    use tower::util::ServiceExt;
    let response = registry_breg::metrics::metrics_app(
        Arc::new(registry_breg::metrics::Metrics::without_pool_for_test()),
        registry_platform_config::Posture::Production,
    )
    .oneshot(
        Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("breg_request_refusals_total{"))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
        .sum()
}

/// A batch item is admitted, audited and answered exactly as its own read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_read_answers_each_item_as_its_own_read() {
    let (database, app, prior) =
        dry_run_fixture(batch_registry_source(), "package-statistics-batch-1").await;
    let current = month_code(Utc::now().date_naive());
    let datasets = [
        "records-by-category",
        "records-by-jurisdiction",
        "records-by-category-and-jurisdiction",
    ];
    let mut gets = Vec::new();
    for dataset in datasets {
        gets.push(
            get_json(
                &app,
                &format!(
                    "/v1/statistics/{dataset}:live?accessProfile=analyst-wide&from={prior}&to={current}"
                ),
                claims("analyst-wide", false),
            )
            .await,
        );
    }
    let before = answered_operations(&database).len();
    let reads = datasets
        .iter()
        .map(|dataset| {
            json!({"dataset":dataset,"operation":"read-live","accessProfile":"analyst-wide",
                "from":prior,"to":current})
        })
        .collect::<Vec<_>>();
    let response = batch_read(&app, claims("analyst-wide", false), json!(reads)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(response.headers().contains_key("repr-digest"));
    let results = body_json(response).await["results"].clone();
    let results = results.as_array().expect("results are a list");
    assert_eq!(results.len(), 3);
    for (index, (result, get)) in results.iter().zip(&gets).enumerate() {
        assert_eq!(result["index"], index);
        assert_eq!(result["dataset"], datasets[index]);
        assert_eq!(result["operation"], "read-live");
        assert_eq!(result["status"], 200);
        assert!(result.get("problem").is_none() && result.get("release").is_none());
        assert_eq!(
            without_evaluated_at(result["document"].clone()),
            without_evaluated_at(get.clone())
        );
    }
    let items = &answered_operations(&database)[before..];
    assert_eq!(
        items,
        datasets
            .iter()
            .map(|dataset| (
                format!("statistics.{dataset}.read-live"),
                "returned".to_owned()
            ))
            .collect::<Vec<_>>()
    );

    // Mixed states: a release version, a dataset the profile cannot read, and
    // a refused selection, each audited as its own read.
    let published = publish(
        &app,
        &prior,
        "batch-final",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let header = body_json(published).await;
    let release_uri = format!(
        "/v1/statistics/records-by-category/releases/{prior}/versions/1?accessProfile=analyst-wide&table=category&dimension.category=a"
    );
    let release_get = get_json(&app, &release_uri, claims("analyst-wide", false)).await;
    let before = answered_operations(&database).len();
    let refusals_before = refusals_total().await;
    let response = batch_read(
        &app,
        claims("analyst-wide", false),
        json!([
            {"dataset":"records-by-category","operation":"read-release-version",
                "accessProfile":"analyst-wide","period":prior,"version":1,
                "table":"category","dimension":{"category":["a"]}},
            {"dataset":"records-withheld","operation":"read-live","accessProfile":"analyst-wide",
                "from":prior,"to":current},
            {"dataset":"records-by-category","operation":"read-live","accessProfile":"analyst-wide",
                "from":prior,"to":current,"table":"category","dimension":{"category":["zz"]}}
        ]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let results = body_json(response).await["results"].clone();
    assert_eq!(results[0]["status"], 200);
    assert_eq!(results[0]["document"], release_get);
    assert_eq!(
        results[0]["release"],
        json!({"version":1,"status":"final","contentDigest":header["contentDigest"]})
    );
    // As its GET answers: a profile that cannot read the dataset is refused,
    // and counted as a refusal although the batch answers 200.
    assert_eq!(results[1]["status"], 403, "{}", results[1]);
    assert!(refusals_total().await > refusals_before);
    assert_eq!(results[1]["problem"]["code"], "profile.not-authorized");
    assert!(results[1].get("document").is_none());
    assert_eq!(results[2]["status"], 400);
    assert_eq!(results[2]["problem"]["code"], "query.invalid");
    assert_eq!(results[2]["problem"]["fieldPath"], "dimension.category");
    let items = answered_operations(&database)[before..].to_vec();
    assert_eq!(items.len(), 3, "{items:?}");
    assert_eq!(
        items[0],
        (
            "statistics.records-by-category.read-release-version".to_owned(),
            "returned".to_owned()
        )
    );
    assert_eq!(items[2].0, "statistics.records-by-category.read-live");
    assert_ne!(items[2].1, "returned");
    assert_ne!(items[1].1, "returned");

    // Statistics never act for a party. A batch naming one, or a stated
    // actor, is refused whole before any item reads, so no item is audited
    // as a read the caller never received.
    let read_two = serde_json::to_vec(&json!({"reads": [
        {"dataset":"records-by-category","operation":"read-live",
            "accessProfile":"analyst-wide","from":prior,"to":current},
        {"dataset":"records-by-jurisdiction","operation":"read-live",
            "accessProfile":"analyst-wide","from":prior,"to":current}
    ]}))
    .expect("batch body serializes");
    // A malformed header is refused by the shared acting-for middleware
    // before the batch handler, so it writes no entry; the others write one
    // batch refusal.
    for (headers, expected_code, entries) in [
        (
            vec![("registry-acting-for", "not-a-uuid")],
            "request.acting-for-invalid",
            0,
        ),
        (
            vec![(
                "registry-acting-for",
                "00000000-0000-4000-8000-0000000000aa",
            )],
            "request.acting-for-not-applicable",
            1,
        ),
        (
            vec![
                (
                    "registry-acting-for",
                    "00000000-0000-4000-8000-0000000000aa",
                ),
                ("registry-acting-for-actor", "household-member-1"),
            ],
            "request.acting-for-statement-not-accepted",
            1,
        ),
    ] {
        let before = answered_operations(&database).len();
        let mut request_headers = vec![("content-type", "application/json")];
        request_headers.extend(headers.iter().copied());
        let response = send(
            &app,
            Method::POST,
            "/v1/statistics:batch-read",
            Some(claims("analyst-wide", false)),
            &request_headers,
            read_two.clone(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{headers:?}");
        assert!(response.headers().get("registry-acting-for").is_none());
        let body = body_json(response).await;
        assert_eq!(body["code"], expected_code, "{body}");
        assert!(body.get("results").is_none());
        let after = answered_operations(&database)[before..].to_vec();
        assert_eq!(after.len(), entries, "{headers:?}: {after:?}");
        assert!(
            after
                .iter()
                .all(|(operation, outcome)| operation == "statistics.batch-read"
                    && outcome != "returned"),
            "{headers:?}: {after:?}"
        );
    }

    // Whole-request refusals answer before any item.
    let before = answered_operations(&database).len();
    let eleven = (0..11)
        .map(|_| json!({"dataset":"records-by-category","operation":"read-live","accessProfile":"analyst-wide"}))
        .collect::<Vec<_>>();
    assert_problem(
        "eleven reads",
        batch_read(&app, claims("analyst-wide", false), json!(eleven)).await,
        (StatusCode::BAD_REQUEST, "request.invalid", None),
        &[],
    )
    .await;
    assert_problem(
        "empty",
        batch_read(&app, claims("analyst-wide", false), json!([])).await,
        (StatusCode::BAD_REQUEST, "request.invalid", None),
        &[],
    )
    .await;
    assert_problem(
        "a member the operation does not take",
        batch_read(
            &app,
            claims("analyst-wide", false),
            json!([{"dataset":"records-by-category","operation":"read-live","period":prior}]),
        )
        .await,
        (StatusCode::BAD_REQUEST, "request.invalid", None),
        &[],
    )
    .await;
    let after = answered_operations(&database)[before..].to_vec();
    assert!(
        after
            .iter()
            .all(|(operation, _)| operation == "statistics.batch-read"),
        "{after:?}"
    );
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

/// The predicted cells of every item are summed before any statement runs;
/// a selection narrows the prediction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_predicted_over_the_cell_cap_is_refused_before_any_read() {
    let database = TestDatabase::create(2).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(cap_registry());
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
            label: "package-statistics-batch-cap-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let app = statistics_router(
        database.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x79; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let from = today
        .checked_sub_days(Days::new(150))
        .expect("range start exists");
    // 151 days of 51 cells each: one read fits, two together exceed 10,000.
    let read = json!({"dataset":"daily-by-category","operation":"read-live","accessProfile":"analyst",
        "from":from.to_string(),"to":today.to_string()});
    assert_problem(
        "two wide reads",
        batch_read(
            &app,
            claims("analyst", true),
            json!([read.clone(), read.clone()]),
        )
        .await,
        (StatusCode::BAD_REQUEST, "query.invalid", None),
        &[],
    )
    .await;
    assert_eq!(
        answered_operations(&database)
            .into_iter()
            .map(|(operation, _)| operation)
            .collect::<Vec<_>>(),
        ["statistics.batch-read"],
        "no item ran"
    );
    let mut narrow = read;
    narrow["table"] = json!("category");
    narrow["dimension"] = json!({"category":["c00"]});
    let response = batch_read(
        &app,
        claims("analyst", true),
        json!([narrow.clone(), narrow]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let results = body_json(response).await["results"].clone();
    for result in results.as_array().expect("results are a list") {
        assert_eq!(result["status"], 200, "{result}");
        assert_eq!(
            statistics_tables::table_cells(&result["document"], "category").len(),
            151
        );
    }
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

const RELEASE_HOOK_INSTANCE: &str = "statistics-hooks-test";

fn release_hook_registry() -> registry_breg::CompiledRegistry {
    let mut source = statistics_registry_source();
    source["statisticalDatasets"]["records-by-category"]["hooks"] =
        json!([{"id":"release-notice","handler":{"type":"url","destinationId":"observer"}}]);
    compile_statistics_registry(source)
}

/// The operator binding of the `observer` destination at a loopback port,
/// signed with a fixed test key.
fn release_hook_destinations(
    registry: &registry_breg::CompiledRegistry,
    port: u16,
) -> (
    tempfile::TempDir,
    Arc<registry_breg::event_destination::ActivatedEventDestinationRegistry>,
) {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().expect("secret directory");
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))
        .expect("secret directory is private");
    let key_path = root.path().join("observer-key");
    std::fs::write(&key_path, [7u8; 32]).expect("signing key writes");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
        .expect("signing key is private");
    let mut config = include_str!("../../../products/breg/examples/minimal/runtime.example.yaml")
        .replace(
            "/var/lib/breg/secrets",
            root.path().to_str().expect("UTF-8 path"),
        )
        .replace("environment: example", "environment: local");
    config.push_str(&format!("\ndestinations:\n  hooks:\n    observer:\n      origin: http://127.0.0.1:{port}/\n      path: /events\n      networkProfile: loopback-http\n      dnsFamily: dual-stack-strict\n      allowedPrivateCidrs: []\n      hmacSha256KeyRef: secret:file/observer-key\n      classificationCeiling: internal\n      deliveryCeilings:\n        attemptTimeoutMilliseconds: 1000\n        maximumAttempts: 2\n"));
    let destinations = registry_breg::runtime_config::parse_runtime_config(
        &config,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    )
    .expect("runtime configuration parses")
    .activate_event_destinations(registry)
    .expect("the observer destination binds the release hook");
    (root, Arc::new(destinations))
}

/// A database, router and destination binding whose statistics service
/// captures release hook events for the `observer` destination.
struct ReleaseHookFixture {
    database: TestDatabase,
    app: axum::Router,
    compiled: Arc<registry_breg::CompiledRegistry>,
    identity: registry_breg::postgres::ExpectedRegistryIdentity,
    /// Holds the signing key file for as long as the fixture lives.
    _secrets: tempfile::TempDir,
    destinations: Arc<registry_breg::event_destination::ActivatedEventDestinationRegistry>,
    prior_period: String,
}

async fn release_hook_fixture(label: &str, port: u16) -> ReleaseHookFixture {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(release_hook_registry());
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
            label,
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    seed_records(&pool, lock_key, &identity, &compiled, today, prior).await;
    let (secrets, destinations) = release_hook_destinations(&compiled, port);
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x7a; 32].into())
            .expect("audit profile is keyed"),
    );
    let statistics = PostgresStatisticsService::new(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit.clone(),
    )
    .with_event_destinations(Some(destinations.clone()), RELEASE_HOOK_INSTANCE);
    let app = statistics_router_over(
        pool,
        compiled.clone(),
        identity.clone(),
        lock_key,
        audit,
        statistics,
    );
    ReleaseHookFixture {
        database,
        app,
        compiled,
        identity,
        _secrets: secrets,
        destinations,
        prior_period: month_code(prior),
    }
}

async fn release_outbox_rows(database: &TestDatabase) -> Vec<tokio_postgres::Row> {
    database
        .admin
        .query(
            "SELECT event_id, event_type, trigger, entity_id, record_reference, record_revision,
                    payload, created_at
               FROM registry_internal.registry_outbox
           ORDER BY outbox_id",
            &[],
        )
        .await
        .expect("outbox rows read")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_hooks_capture_one_identifier_only_event_per_committed_release_change() {
    // Nothing is delivered here, so the bound port is never contacted.
    let ReleaseHookFixture {
        database,
        app,
        compiled,
        identity,
        _secrets,
        prior_period,
        ..
    } = release_hook_fixture("package-statistics-release-hooks-1", 9).await;
    let publisher = claims("publisher", false);
    let dataset = &compiled.statistical_datasets()["records-by-category"];
    let reference = format!("records-by-category/{prior_period}");

    let published = publish(
        &app,
        &prior_period,
        "hook-publish",
        "provisional",
        publisher.clone(),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let header = body_json(published).await;
    assert_eq!(release_row_count(&database, "registry_outbox").await, 1);
    assert_eq!(
        release_row_count(&database, "registry_webhook_deliveries").await,
        1
    );

    // A replay of the committed key answers the stored response and captures
    // nothing; a refused publication captures nothing.
    let replayed = publish(
        &app,
        &prior_period,
        "hook-publish",
        "provisional",
        publisher.clone(),
    )
    .await;
    assert_eq!(replayed.status(), StatusCode::CREATED);
    let current_period = month_code(Utc::now().date_naive());
    let refused = publish(
        &app,
        &current_period,
        "hook-unended",
        "final",
        publisher.clone(),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(release_row_count(&database, "registry_outbox").await, 1);
    assert_eq!(
        release_row_count(&database, "registry_webhook_deliveries").await,
        1
    );

    let withdrawn = withdraw(&app, &prior_period, 1, "hook-withdraw", publisher.clone()).await;
    assert_eq!(withdrawn.status(), StatusCode::OK);
    let replayed_withdrawal =
        withdraw(&app, &prior_period, 1, "hook-withdraw", publisher.clone()).await;
    assert_eq!(replayed_withdrawal.status(), StatusCode::OK);
    let again = withdraw(
        &app,
        &prior_period,
        1,
        "hook-withdraw-again",
        publisher.clone(),
    )
    .await;
    assert_eq!(again.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(release_row_count(&database, "registry_outbox").await, 2);
    assert_eq!(
        release_row_count(&database, "registry_webhook_deliveries").await,
        2
    );

    // A publication whose commit fails captures nothing: the event is part of
    // the release transaction.
    install_commit_fault(
        &database,
        "registry_statistical_release_versions",
        "RAISE EXCEPTION 'test refuses this release commit';",
    )
    .await;
    let failed = publish(
        &app,
        &prior_period,
        "hook-commit-refused",
        "final",
        publisher.clone(),
    )
    .await;
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    remove_commit_fault(&database, "registry_statistical_release_versions").await;
    assert_eq!(release_row_count(&database, "registry_outbox").await, 2);
    assert_eq!(
        release_row_count(&database, "registry_webhook_deliveries").await,
        2
    );

    // The corrected final is a second version, and its own published event.
    let corrected = publish(&app, &prior_period, "hook-corrected", "final", publisher).await;
    assert_eq!(corrected.status(), StatusCode::CREATED);
    assert_eq!(release_row_count(&database, "registry_outbox").await, 3);
    assert_eq!(
        release_row_count(&database, "registry_webhook_deliveries").await,
        3
    );

    let rows = release_outbox_rows(&database).await;
    let corrected_row = &rows[2];
    let corrected_id = corrected_row.get::<_, uuid::Uuid>(0);
    assert_eq!(
        corrected_id,
        registry_breg::release_hooks::release_event_id(
            "release-notice",
            &reference,
            2,
            registry_breg::contract::ReleaseEventTransition::Published,
        )
        .expect("release event id derives")
    );
    assert_eq!(corrected_row.get::<_, i64>(5), 2);
    let corrected_envelope = registry_platform_hooks::HookEnvelope::from_canonical_bytes(
        &corrected_row.get::<_, Vec<u8>>(6),
        &registry_platform_hooks::EnvelopeLimits::default(),
    )
    .expect("the stored payload is one canonical envelope");
    assert_eq!(
        corrected_envelope.subject,
        registry_platform_hooks::EventSubject::release(reference.clone(), 2)
    );
    assert_eq!(
        corrected_envelope.data,
        json!({
            "datasetId": "records-by-category",
            "periodCode": prior_period,
            "version": 2,
            "status": "final",
            "transition": "published",
            "definitionDigest": dataset.definition_digest,
        })
    );
    for (row, transition) in rows.iter().zip([
        registry_breg::contract::ReleaseEventTransition::Published,
        registry_breg::contract::ReleaseEventTransition::Withdrawn,
    ]) {
        let event_id = row.get::<_, uuid::Uuid>(0);
        assert_eq!(
            event_id,
            registry_breg::release_hooks::release_event_id(
                "release-notice",
                &reference,
                1,
                transition
            )
            .expect("release event id derives")
        );
        assert_eq!(row.get::<_, String>(1), "release-notice");
        assert_eq!(row.get::<_, String>(2), "statistical-release");
        assert_eq!(row.get::<_, String>(3), "records-by-category");
        assert_eq!(row.get::<_, String>(4), reference);
        assert_eq!(row.get::<_, i64>(5), 1);
        let payload = row.get::<_, Vec<u8>>(6);
        let envelope = registry_platform_hooks::HookEnvelope::from_canonical_bytes(
            &payload,
            &registry_platform_hooks::EnvelopeLimits::default(),
        )
        .expect("the stored payload is one canonical envelope");
        assert_eq!(envelope.id, event_id.to_string());
        assert_eq!(envelope.event_type, "release-notice");
        assert_eq!(
            envelope.source,
            format!("urn:registrystack:registry:{PACKAGE_ID}:instance:{RELEASE_HOOK_INSTANCE}")
        );
        assert_eq!(
            envelope.subject,
            registry_platform_hooks::EventSubject::release(reference.clone(), 1)
        );
        assert_eq!(
            envelope.dataschema,
            registry_breg::release_hooks::RELEASE_EVENT_SCHEMA
        );
        assert_eq!(
            envelope.causation,
            registry_platform_hooks::Causation::root(&envelope.id)
        );
        assert_eq!(
            std::time::SystemTime::from(envelope.time),
            row.get::<_, std::time::SystemTime>(7)
        );
        assert_eq!(
            envelope.data,
            json!({
                "datasetId": "records-by-category",
                "periodCode": prior_period,
                "version": 1,
                "status": "provisional",
                "transition": transition.as_str(),
                "definitionDigest": dataset.definition_digest,
            })
        );
        let text = std::str::from_utf8(&payload).expect("payload is UTF-8");
        for absent in [
            header["contentDigest"].as_str().expect("content digest"),
            header["computedAt"].as_str().expect("computed at"),
            identity.package_digest.as_str(),
            "source-data-error",
            "cells",
            PRINCIPAL_CANARY,
            "hook-publish",
            "hook-withdraw",
        ] {
            assert!(!text.contains(absent), "release event carried {absent}");
        }
    }
    let deliveries = database
        .admin
        .query(
            "SELECT compiled_delivery_id, logical_destination_id, data_schema, operator_replay
               FROM registry_internal.registry_webhook_deliveries",
            &[],
        )
        .await
        .expect("delivery rows read");
    for delivery in deliveries {
        assert_eq!(
            delivery.get::<_, String>(0),
            "events.statistics.records-by-category.release-notice.webhook"
        );
        assert_eq!(delivery.get::<_, String>(1), "observer");
        assert_eq!(
            delivery.get::<_, String>(2),
            registry_breg::release_hooks::RELEASE_EVENT_SCHEMA
        );
        assert!(delivery.get::<_, bool>(3));
    }
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unbound_release_hook_refuses_the_publication_and_captures_nothing() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(release_hook_registry());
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
            label: "package-statistics-release-hooks-unbound",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let prior = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    seed_records(&pool, lock_key, &identity, &compiled, today, prior).await;
    // No event destinations are bound, so the hook cannot be captured.
    let app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x7b; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let response = publish(
        &app,
        &month_code(prior),
        "unbound-publish",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    for table in [
        "registry_statistical_release_versions",
        "registry_statistical_release_contents",
        "registry_outbox",
        "registry_webhook_deliveries",
        "registry_idempotency",
    ] {
        assert_eq!(release_row_count(&database, table).await, 0, "{table}");
    }
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_hook_deliveries_sign_identifier_only_bytes_and_refuse_callback_answers() {
    use axum::{body::Bytes, extract::State, http::HeaderMap, routing::post};
    type Received = Arc<tokio::sync::Mutex<Vec<(HeaderMap, Vec<u8>)>>>;
    // Every delivery is answered with a proposal, which a release observer
    // has no authority to apply.
    async fn receive(
        State(received): State<Received>,
        headers: HeaderMap,
        body: Bytes,
    ) -> (StatusCode, [(&'static str, &'static str); 1], &'static [u8]) {
        received.lock().await.push((headers, body.to_vec()));
        (
            StatusCode::OK,
            [("content-type", "application/json")],
            br#"{"answer":"proposal","document":{"action":"release-callback","input":{},"outcome":{}}}"#
                .as_slice(),
        )
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("receiver binds");
    let port = listener.local_addr().expect("receiver address").port();
    let received: Received = Arc::default();
    let receiver_app = axum::Router::new()
        .route("/events", post(receive))
        .with_state(received.clone());
    let receiver = tokio::spawn(async move {
        axum::serve(listener, receiver_app)
            .await
            .expect("receiver serves")
    });
    let ReleaseHookFixture {
        database,
        app,
        compiled,
        identity,
        _secrets,
        destinations,
        prior_period,
    } = release_hook_fixture("package-statistics-release-hooks-2", port).await;
    let publisher = claims("publisher", false);
    let published = publish(
        &app,
        &prior_period,
        "signed-publish",
        "final",
        publisher.clone(),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let withdrawn = withdraw(&app, &prior_period, 1, "signed-withdraw", publisher).await;
    assert_eq!(withdrawn.status(), StatusCode::OK);

    let handlers = registry_breg::hooks::local_hook_handlers(&compiled, &identity.activation_id);
    let service = registry_breg::hooks::HookDeliveryService::new(
        database.runtime_config.build_pool().expect("pool builds"),
        destinations,
        Arc::new(handlers),
        compiled.clone(),
        identity.clone(),
        RELEASE_HOOK_INSTANCE,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        Duration::from_secs(2),
        database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into())
                .expect("audit profile is keyed"),
        ),
    );
    for _ in 0..2 {
        assert_eq!(
            service.deliver_once().await,
            Ok(registry_breg::hooks::HookWorkOutcome::DeadLettered)
        );
    }
    let states = database
        .admin
        .query(
            "SELECT state, proposal_code FROM registry_internal.registry_webhook_delivery_state",
            &[],
        )
        .await
        .expect("delivery states read");
    assert_eq!(states.len(), 2);
    for state in states {
        assert_eq!(state.get::<_, String>(0), "dead-lettered");
        assert_eq!(
            state.get::<_, Option<String>>(1).as_deref(),
            Some("hook.proposal.observer-only")
        );
    }

    let withdrawn_payload: Vec<u8> = database
        .admin
        .query_one(
            "SELECT payload FROM registry_internal.registry_outbox WHERE event_id = $1",
            &[&registry_breg::release_hooks::release_event_id(
                "release-notice",
                &format!("records-by-category/{prior_period}"),
                1,
                registry_breg::contract::ReleaseEventTransition::Withdrawn,
            )
            .expect("release event id derives")],
        )
        .await
        .expect("withdrawn event payload reads")
        .get(0);
    let requests = received.lock().await;
    assert_eq!(requests.len(), 2);
    let (headers, body) = requests
        .iter()
        .find(|(_, body)| *body == withdrawn_payload)
        .expect("the withdrawn release was delivered as its stored bytes");
    use registry_platform_crypto::delivery_signature::{
        verify, DeliveryKey, DeliveryKeys, SignedContent, DELIVERY_TOLERANCE,
    };
    verify(
        &DeliveryKeys::new(DeliveryKey::new(&[7; 32]).expect("key"), None).expect("keys"),
        SignedContent {
            id: headers["webhook-id"].to_str().expect("webhook id"),
            timestamp: headers["webhook-timestamp"]
                .to_str()
                .expect("webhook timestamp"),
            signature: headers["webhook-signature"]
                .to_str()
                .expect("webhook signature"),
            body,
        },
        std::time::SystemTime::now(),
        DELIVERY_TOLERANCE,
    )
    .expect("the delivery is signed with the destination key");
    let envelope: Value = serde_json::from_slice(body).expect("delivered body is JSON");
    assert_eq!(
        envelope["data"]
            .as_object()
            .expect("data is an object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "datasetId",
            "definitionDigest",
            "periodCode",
            "status",
            "transition",
            "version"
        ])
    );
    assert_eq!(envelope["data"]["transition"], "withdrawn");
    assert_eq!(envelope["data"]["status"], "final");
    let digests = std::str::from_utf8(body)
        .expect("body is UTF-8")
        .matches("sha256:")
        .count();
    assert_eq!(digests, 1, "only the definition digest is carried");
    let text = std::str::from_utf8(body).expect("body is UTF-8");
    for absent in [
        "source-data-error",
        "cells",
        "measure",
        "reason",
        PRINCIPAL_CANARY,
        "principal",
        "purpose",
        "signed-withdraw",
        identity.package_digest.as_str(),
    ] {
        assert!(
            !text.contains(absent),
            "withdrawn delivery carried {absent}"
        );
    }
    drop(requests);
    receiver.abort();
    database.cleanup().await;
}

/// On real PostgreSQL, a multi-dimension protected release with true zeros, a
/// nullable dimension (`_U`), suppression and rounded totals produces tables
/// whose cells are in bijection with the computed cube, with `_T` absent from
/// JSON and CSV, and a single table's CSV sums directly without filtering a
/// total row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tabled_release_bijection_with_zeros_nulls_suppression_rounded_totals_and_csv_sum() {
    let mut source = statistics_registry_source();
    source["vocabularies"]["category"]["values"] = json!(["a", "b", "c"]);
    source["recordTypes"]["record"]["fields"] = json!([
        {"id":"subject","type":"string","maximumLength":128,"required":true,"classification":"internal"},
        {"id":"active","type":"boolean","required":true,"classification":"internal"},
        {"id":"category","type":"vocabulary-code","vocabulary":"category","required":true,"classification":"internal"},
        {"id":"event-date","type":"date","required":true,"classification":"internal"},
        {"id":"jurisdiction","type":"vocabulary-code","vocabulary":"jurisdiction","required":false,"classification":"internal"}
    ]);
    source["statisticalDatasets"]["records-by-category"]["dimensions"] =
        json!(["category", "jurisdiction"]);
    source["statisticalDatasets"]["records-by-category"]["disclosure"] = json!({
        "type":"minimum-count-and-rounding","minimumCount":3,"roundingBase":5,
        "contributor":{"type":"each-record"}
    });
    let compiled = Arc::new(compile_statistics_registry(source));
    let database = TestDatabase::create(4).await;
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
            label: "package-statistics-tables-bijection-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();

    let today = Utc::now().date_naive();
    let prior_date = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let prior = month_code(prior_date);

    // Seed 10 active records in the prior month:
    //   a/north: 6 (rounds to 5)
    //   a/south: 0 (true zero -> exact 0)
    //   a/_U:    3 (at threshold -> rounds to 5)
    //   b/north: 1 (below threshold -> suppressed)
    //   b/south: 0, b/_U: 0, c/*: 0 (true zeros -> exact 0)
    let entity = &compiled.entities()["record"];
    let table = quote_identifier(&entity.physical_table);
    let subject = quote_identifier(&entity.fields["subject"].physical_name);
    let active = quote_identifier(&entity.fields["active"].physical_name);
    let category = quote_identifier(&entity.fields["category"].physical_name);
    let event_date = quote_identifier(&entity.fields["event-date"].physical_name);
    let jurisdiction = quote_identifier(&entity.fields["jurisdiction"].physical_name);
    let sql = format!(
        "INSERT INTO registry_data.{table}
             (record_id, record_revision, record_lifecycle, active_package_revision,
              {subject}, {active}, {category}, {event_date}, {jurisdiction})
         VALUES ($1::text::uuid, 1, 'active', $2, $1, true, $3, $4, $5)"
    );
    let rows: [(&str, Option<&str>); 10] = [
        ("a", Some("north")),
        ("a", Some("north")),
        ("a", Some("north")),
        ("a", Some("north")),
        ("a", Some("north")),
        ("a", Some("north")),
        ("a", None),
        ("a", None),
        ("a", None),
        ("b", Some("north")),
    ];
    for (index, (cat, jur)) in rows.iter().enumerate() {
        let id = format!("00000000-0000-4000-8000-{:012}", index + 1);
        database
            .admin
            .execute(&sql, &[&id, &identity.activation_id, cat, &prior_date, jur])
            .await
            .expect("bijection fixture row inserts");
    }

    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x7d; 32].into())
            .expect("audit profile is keyed"),
    );
    let app = statistics_router(
        pool,
        compiled,
        identity,
        lock_key,
        audit,
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );

    let published = publish(
        &app,
        &prior,
        "bijection-final",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);

    let response = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior}/versions/1?accessProfile=reader"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = body_bytes(response).await;
    let text = std::str::from_utf8(&bytes).expect("UTF-8 JSON");
    assert!(
        !text.contains("\"_T\""),
        "_T must not appear in JSON: {text}"
    );
    let document: Value = serde_json::from_slice(&bytes).expect("JSON");
    assert_eq!(
        document["format"],
        "id.registrystack.org/formats/breg/statistics/v2"
    );
    assert_eq!(document["dataset"]["unitType"], "record");
    assert!(document["dataset"].get("unit").is_none());
    assert_eq!(
        document["dimensions"],
        json!([
            {"field":"category","vocabulary":"category","codes":["a","b","c"]},
            {"field":"jurisdiction","vocabulary":"jurisdiction","codes":["north","south","_U"]}
        ])
    );
    assert_eq!(
        statistics_tables::table_ids(&document),
        vec![
            "category.jurisdiction",
            "category",
            "jurisdiction",
            "_total"
        ]
    );

    // Map every table cell back into the flat cube coordinate `(category, jurisdiction)`
    // and prove bijection with the hand-computed disclosed cube.
    let mut reconstructed: BTreeMap<(String, String), Value> = BTreeMap::new();
    for table in document["tables"].as_array().expect("tables") {
        let table_dims: Vec<&str> = table["dimensions"]
            .as_array()
            .expect("table dimensions")
            .iter()
            .map(|d| d.as_str().expect("dim id"))
            .collect();
        for cell in table["cells"].as_array().expect("table cells") {
            let dims = cell["dimensions"].as_object().expect("dimensions map");
            assert_eq!(dims.len(), table_dims.len());
            for dim in &table_dims {
                assert!(dims.contains_key(*dim), "missing {dim} in {cell}");
            }
            let key = (
                dims.get("category")
                    .and_then(Value::as_str)
                    .unwrap_or("_T")
                    .to_owned(),
                dims.get("jurisdiction")
                    .and_then(Value::as_str)
                    .unwrap_or("_T")
                    .to_owned(),
            );
            let previous =
                reconstructed.insert(key.clone(), json!([cell["value"], cell["status"]]));
            assert!(previous.is_none(), "duplicate cube coordinate {key:?}");
        }
    }
    let expected_cube: BTreeMap<(String, String), Value> = [
        // category.jurisdiction (3 * 3 = 9 cells)
        ("a", "north", json!([5, "rounded"])),
        ("a", "south", json!([0, "exact"])),
        ("a", "_U", json!([5, "rounded"])),
        ("b", "north", json!([null, "suppressed"])),
        ("b", "south", json!([0, "exact"])),
        ("b", "_U", json!([0, "exact"])),
        ("c", "north", json!([0, "exact"])),
        ("c", "south", json!([0, "exact"])),
        ("c", "_U", json!([0, "exact"])),
        // category (3 cells)
        ("a", "_T", json!([10, "rounded"])),
        ("b", "_T", json!([null, "suppressed"])),
        ("c", "_T", json!([0, "exact"])),
        // jurisdiction (3 cells)
        ("_T", "north", json!([5, "rounded"])),
        ("_T", "south", json!([0, "exact"])),
        ("_T", "_U", json!([5, "rounded"])),
        // _total (1 cell)
        ("_T", "_T", json!([10, "rounded"])),
    ]
    .into_iter()
    .map(|(c, j, v)| ((c.to_owned(), j.to_owned()), v))
    .collect();
    assert_eq!(reconstructed, expected_cube);
    assert_eq!(statistics_tables::all_cells(&document).len(), 16);

    // CSV without `table` is refused as invalid query naming `table`.
    let csv_without_table = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=analyst-wide&from={prior}&to={prior}"
        ),
        Some(claims("analyst-wide", false)),
        &[("accept", "text/csv")],
        Vec::new(),
    )
    .await;
    assert_problem(
        "csv without table",
        csv_without_table,
        (StatusCode::BAD_REQUEST, "query.invalid", Some("table")),
        &[],
    )
    .await;

    // Load the `category` table's CSV on live exact counts and sum the value
    // column directly with no total row to filter.
    let live_csv = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=analyst-wide&from={prior}&to={prior}&table=category"
        ),
        Some(claims("analyst-wide", false)),
        &[("accept", "text/csv")],
        Vec::new(),
    )
    .await;
    assert_eq!(live_csv.status(), StatusCode::OK);
    let csv_text = String::from_utf8(body_bytes(live_csv).await).expect("CSV UTF-8");
    assert!(!csv_text.contains("_T"), "{csv_text}");
    let mut lines = csv_text.lines();
    assert_eq!(
        lines.next(),
        Some("period,periodStart,periodEnd,category,measure,value,status")
    );
    let mut csv_sum = 0_u64;
    let mut row_count = 0_usize;
    for line in lines {
        let fields: Vec<&str> = line.split(',').collect();
        assert_eq!(fields.len(), 7, "{line}");
        csv_sum += fields[5].parse::<u64>().expect("numeric count value");
        row_count += 1;
    }
    assert_eq!(row_count, 3);
    assert_eq!(csv_sum, 10);

    // CSV for `_total` has no dimension columns and carries the single grand total row.
    let total_csv = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=analyst-wide&from={prior}&to={prior}&table=_total"
        ),
        Some(claims("analyst-wide", false)),
        &[("accept", "text/csv")],
        Vec::new(),
    )
    .await;
    assert_eq!(total_csv.status(), StatusCode::OK);
    let total_csv_text = String::from_utf8(body_bytes(total_csv).await).expect("CSV UTF-8");
    let total_lines: Vec<&str> = total_csv_text.lines().collect();
    assert_eq!(total_lines.len(), 2, "{total_csv_text}");
    assert_eq!(
        total_lines[0],
        "period,periodStart,periodEnd,measure,value,status"
    );
    assert!(
        total_lines[1].ends_with(",count,10,exact"),
        "{total_csv_text}"
    );

    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

/// A legacy flat-cells stored release without `format` still verifies its
/// stored bytes against `content_digest` and serves in the v2 tabled form;
/// tampering the stored legacy bytes fails integrity verification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stored_legacy_flat_document_verifies_digest_and_serves_v2_tables() {
    let (database, app, prior) = dry_run_fixture(
        statistics_registry_source(),
        "package-statistics-legacy-flat-1",
    )
    .await;

    // Publish version 1 (v2 tabled) so header metadata and package/definition digests exist.
    let published = publish(
        &app,
        &prior,
        "legacy-base",
        "provisional",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let v1_doc = get_json(
        &app,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior}/versions/1?accessProfile=reader"
        ),
        claims("reader", false),
    )
    .await;

    // Build a canonical legacy flat-cells document (no `format`, `dataset.unit`, `_T` in cells).
    let period_info = &v1_doc["periods"][0];
    let legacy_value = json!({
        "dataset": {
            "id": v1_doc["dataset"]["id"],
            "unit": "record",
            "measures": v1_doc["dataset"]["measures"],
            "periodKind": v1_doc["dataset"]["periodKind"],
            "granularity": v1_doc["dataset"]["granularity"],
            "population": v1_doc["dataset"]["population"],
            "definitionDigest": v1_doc["dataset"]["definitionDigest"]
        },
        "periods": [period_info],
        "dimensions": [
            {"field": "category", "vocabulary": "category", "codes": ["a", "b", "_T"]}
        ],
        "cells": [
            {"period": prior, "dimensions": {"category": "a"}, "measure": "count", "value": 5, "status": "rounded"},
            {"period": prior, "dimensions": {"category": "b"}, "measure": "count", "value": null, "status": "suppressed"},
            {"period": prior, "dimensions": {"category": "_T"}, "measure": "count", "value": 5, "status": "rounded"}
        ],
        "release": {
            "period": prior,
            "version": 2,
            "status": "final",
            "snapshot": v1_doc["release"]["snapshot"],
            "computedAt": v1_doc["release"]["computedAt"],
            "packageDigest": v1_doc["release"]["packageDigest"]
        },
        "disclosure": {
            "method": "minimum-count-and-rounding",
            "minimumCount": 5,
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

    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_versions
                 (dataset_id, period_code, release_version, release_status,
                  history_head_position, snapshot_reference, computed_at,
                  package_digest, definition_digest, content_digest, code_lists)
             SELECT dataset_id, period_code, 2, 'final',
                    history_head_position, snapshot_reference, computed_at,
                    package_digest, definition_digest, $2, code_lists
               FROM registry_internal.registry_statistical_release_versions
              WHERE dataset_id = 'records-by-category' AND period_code = $1
                AND release_version = 1",
            &[&prior, &legacy_digest],
        )
        .await
        .expect("legacy release header inserts");
    database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_statistical_release_contents
                 (dataset_id, period_code, release_version, document)
             VALUES ('records-by-category', $1, 2, $2)",
            &[&prior, &legacy_bytes],
        )
        .await
        .expect("legacy release content inserts");

    // Version read, latest read, and series read all upgrade to the v2 tabled shape.
    for uri in [
        format!("/v1/statistics/records-by-category/releases/{prior}/versions/2?accessProfile=reader"),
        format!("/v1/statistics/records-by-category/releases/{prior}?accessProfile=reader"),
        format!("/v1/statistics/records-by-category/releases:series?accessProfile=reader&from={prior}&to={prior}"),
    ] {
        let doc = get_json(&app, &uri, claims("reader", false)).await;
        assert_eq!(
            doc["format"],
            "id.registrystack.org/formats/breg/statistics/v2",
            "{uri}"
        );
        assert_eq!(doc["dataset"]["unitType"], "record", "{uri}");
        assert!(doc["dataset"].get("unit").is_none(), "{uri}");
        assert_eq!(
            statistics_tables::table_ids(&doc),
            vec!["category", "_total"],
            "{uri}"
        );
        assert_eq!(
            category_cells(&doc, &prior),
            json!([
                ["a", 5, "rounded"],
                ["b", null, "suppressed"],
                ["_T", 5, "rounded"]
            ]),
            "{uri}"
        );
        assert_eq!(
            doc["dimensions"],
            json!([{"field":"category","vocabulary":"category","codes":["a","b"]}]),
            "{uri}"
        );
    }

    // Table selection and CSV work over upgraded legacy releases.
    let csv = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior}/versions/2?accessProfile=reader&table=category"
        ),
        Some(claims("reader", false)),
        &[("accept", "text/csv")],
        Vec::new(),
    )
    .await;
    assert_eq!(csv.status(), StatusCode::OK);
    let csv_text = String::from_utf8(body_bytes(csv).await).expect("CSV UTF-8");
    assert!(!csv_text.contains("_T"), "{csv_text}");
    assert_eq!(csv_text.lines().count(), 3, "{csv_text}");

    // Tampering with the stored legacy bytes fails digest verification.
    let mut tampered = legacy_bytes.clone();
    tampered.push(b' ');
    database
        .admin
        .execute(
            "UPDATE registry_internal.registry_statistical_release_contents
                SET document = $2
              WHERE dataset_id = 'records-by-category' AND period_code = $1 AND release_version = 2",
            &[&prior, &tampered],
        )
        .await
        .expect("tampered bytes update");
    let corrupted = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category/releases/{prior}/versions/2?accessProfile=reader"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(corrupted.status(), StatusCode::SERVICE_UNAVAILABLE);

    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

/// Two independent publications of identical data (seeded in opposite row
/// orders) produce identical tabled documents and deterministic content digests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_publications_of_identical_data_produce_the_same_content_digest() {
    let compiled = Arc::new(compiled_registry());
    let today = Utc::now().date_naive();
    let prior_date = today
        .with_day(1)
        .expect("current month has a first day")
        .checked_sub_days(Days::new(1))
        .expect("previous month exists");
    let prior = month_code(prior_date);
    let forward = default_seed_rows(today, prior_date);
    let mut reversed = forward.clone();
    reversed.reverse();

    let mut parsed_docs = Vec::new();
    for (index, rows) in [forward, reversed].into_iter().enumerate() {
        let database = TestDatabase::create(4).await;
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
                label: "package-statistics-deterministic-digest-1",
            },
        )
        .await
        .expect("runtime identity initializes");
        migration_task.abort();

        let pool = database.runtime_config.build_pool().expect("pool builds");
        let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
        seed_rows(&pool, lock_key, &identity, &compiled, &rows).await;
        let audit = database.audit(
            AuditProfile::production_from_secret_bytes(vec![0x7e; 32].into())
                .expect("audit profile is keyed"),
        );
        let app = statistics_router(
            pool,
            compiled.clone(),
            identity,
            lock_key,
            audit,
            Arc::new(std::sync::Mutex::new(Vec::new())),
            None,
        );
        let published = publish(
            &app,
            &prior,
            &format!("deterministic-publish-{index}"),
            "final",
            claims("publisher", false),
        )
        .await;
        assert_eq!(published.status(), StatusCode::CREATED);
        let header = body_json(published).await;
        let stored_bytes: Vec<u8> = database
            .admin
            .query_one(
                "SELECT document FROM registry_internal.registry_statistical_release_contents
                  WHERE dataset_id = 'records-by-category' AND period_code = $1 AND release_version = 1",
                &[&prior],
            )
            .await
            .expect("stored document reads")
            .get(0);
        let expected_digest = format!(
            "sha256:{}",
            registry_breg::statistics::sha256_hex(&stored_bytes)
        );
        assert_eq!(header["contentDigest"], expected_digest);
        let doc: registry_breg::statistics::StatisticsDocument =
            serde_json::from_slice(&stored_bytes).expect("stored v2 document decodes");
        let recomputed = registry_breg::statistics::canonical_document_and_digest(&doc)
            .expect("stored v2 document recanonicalizes");
        assert_eq!(recomputed.bytes, stored_bytes);
        assert_eq!(recomputed.content_digest, expected_digest);
        parsed_docs.push(doc);
        database.cleanup().await;
    }

    // Every dataset, period, dimension, table, and disclosure member matches
    // across both independent databases regardless of seed order.
    assert_eq!(parsed_docs[0].format, parsed_docs[1].format);
    assert_eq!(parsed_docs[0].dataset, parsed_docs[1].dataset);
    assert_eq!(parsed_docs[0].periods, parsed_docs[1].periods);
    assert_eq!(parsed_docs[0].dimensions, parsed_docs[1].dimensions);
    assert_eq!(parsed_docs[0].tables, parsed_docs[1].tables);
    assert_eq!(parsed_docs[0].disclosure, parsed_docs[1].disclosure);
    assert_eq!(
        parsed_docs[0].release.as_ref().unwrap().package_digest,
        parsed_docs[1].release.as_ref().unwrap().package_digest
    );

    // Align only the per-database wall clock (`computedAt`) and genesis
    // `snapshot` UUID, then verify identical canonical bytes and contentDigest.
    let fixed_computed_at = "2026-01-15T12:00:00Z".to_owned();
    let fixed_snapshot = parsed_docs[0].release.as_ref().unwrap().snapshot.clone();
    for doc in &mut parsed_docs {
        let release = doc.release.as_mut().expect("release metadata");
        release.computed_at = fixed_computed_at.clone();
        release.snapshot = fixed_snapshot.clone();
    }
    let first = registry_breg::statistics::canonical_document_and_digest(&parsed_docs[0])
        .expect("first canonical");
    let second = registry_breg::statistics::canonical_document_and_digest(&parsed_docs[1])
        .expect("second canonical");
    assert_eq!(first.content_digest, second.content_digest);
    assert_eq!(first.bytes, second.bytes);
}

/// Unknown tables return `404 statistics.table-not-published` without echoing
/// caller input across single and batch reads; unauthorized callers still get
/// 403; dataset metadata exposes `unitType` and `disclosure` contributor; and
/// `table` narrows `predicted_cells` for the response cell cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn table_not_published_404_metadata_disclosure_cell_cap_and_denied_access() {
    let mut source = statistics_registry_source();
    // Add an exact public dataset alongside the protected dataset.
    source["recordTypes"]["public-item"] = json!({
        "primaryDataset": "statistics-http",
        "route": "public-items",
        "mutationMode": "mutable",
        "classification": "public",
        "fields": [
            {"id":"active","type":"boolean","required":true,"classification":"public"},
            {"id":"category","type":"vocabulary-code","vocabulary":"category","required":true,"classification":"public"},
            {"id":"event-date","type":"date","required":true,"classification":"public"}
        ]
    });
    source["statisticalDatasets"]["public-counts"] = json!({
        "recordType": "public-item",
        "population": {"field": "active", "equals": true},
        "period": {"type":"flow","field":"event-date","granularity":"month","firstPeriod":"2025-01"},
        "dimensions": ["category"],
        "disclosure": {"type":"exact-public-values"}
    });
    source["accessProfiles"]["publisher"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "public-item",
            "operations": ["list"],
            "readableFields": ["active", "category", "event-date"],
            "filterableFields": ["active", "category", "event-date"],
            "allowCount": true,
            "rowBoundaries": "unrestricted"
        }));
    source["accessProfiles"]["publisher"]["permissions"]["datasets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"dataset":"public-counts","operations":["publish","read-releases"]}));
    source["accessProfiles"]["reader"]["permissions"]["datasets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"dataset":"public-counts","operations":["read-releases"]}));

    let (database, app, prior) = dry_run_fixture(source, "package-statistics-table-404-1").await;

    // 1. Metadata exposes `unitType`, no `_T` in dimensions, and `disclosure` without thresholds.
    let metadata = get_json(
        &app,
        "/v1/registry?accessProfile=reader",
        claims("reader", false),
    )
    .await;
    let datasets = metadata["statisticalDatasets"]
        .as_array()
        .expect("statisticalDatasets");
    let protected = datasets
        .iter()
        .find(|d| d["id"] == "records-by-category")
        .expect("protected dataset");
    assert_eq!(protected["unitType"], "record");
    assert!(protected.get("unit").is_none());
    assert_eq!(
        protected["disclosure"],
        json!({
            "method": "minimum-count-and-rounding",
            "contributor": {"type": "each-record"}
        })
    );
    assert!(protected["disclosure"].get("minimumCount").is_none());
    assert!(protected["disclosure"].get("roundingBase").is_none());
    let exact = datasets
        .iter()
        .find(|d| d["id"] == "public-counts")
        .expect("exact dataset");
    assert_eq!(exact["unitType"], "public-item");
    assert_eq!(
        exact["disclosure"],
        json!({"method": "exact-public-values"})
    );

    // 2. Publish version 1 and verify unknown table -> 404 statistics.table-not-published everywhere.
    let published = publish(
        &app,
        &prior,
        "table-404-final",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);

    let canary = "zz-unpublished-canary";
    for (uri, profile) in [
        (
            format!("/v1/statistics/records-by-category:live?accessProfile=analyst-wide&from={prior}&to={prior}&table={canary}"),
            "analyst-wide",
        ),
        (
            format!("/v1/statistics/records-by-category/releases/{prior}?accessProfile=reader&table={canary}"),
            "reader",
        ),
        (
            format!("/v1/statistics/records-by-category/releases/{prior}/versions/1?accessProfile=reader&table={canary}"),
            "reader",
        ),
        (
            format!("/v1/statistics/records-by-category/releases:series?accessProfile=reader&from={prior}&to={prior}&table={canary}"),
            "reader",
        ),
    ] {
        let response = send(
            &app,
            Method::GET,
            &uri,
            Some(claims(profile, false)),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "statistics.table-not-published", "{uri}: {problem}");
        assert!(
            !problem.to_string().contains(canary),
            "404 problem echoed caller table id: {problem}"
        );
    }

    // Batch read item also returns 404 statistics.table-not-published without echoing caller input.
    let batch = batch_read(
        &app,
        claims("analyst-wide", false),
        json!([
            {"dataset":"records-by-category","operation":"read-live","accessProfile":"analyst-wide",
                "from":prior,"to":prior,"table":canary},
            {"dataset":"records-by-category","operation":"read-live","accessProfile":"analyst-wide",
                "from":prior,"to":prior,"table":"_total"}
        ]),
    )
    .await;
    assert_eq!(batch.status(), StatusCode::OK);
    let results = body_json(batch).await["results"].clone();
    assert_eq!(results[0]["status"], 404);
    assert_eq!(
        results[0]["problem"]["code"],
        "statistics.table-not-published"
    );
    assert!(!results[0].to_string().contains(canary));
    assert_eq!(results[1]["status"], 200);
    assert_eq!(
        statistics_tables::table_ids(&results[1]["document"]),
        vec!["_total"]
    );

    // 3. Denied access stays 403 even with an unknown table.
    let denied = send(
        &app,
        Method::GET,
        &format!(
            "/v1/statistics/records-by-category:live?accessProfile=reader&from={prior}&to={prior}&table={canary}"
        ),
        Some(claims("reader", false)),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(denied).await["code"], "profile.not-authorized");

    let audit_text = serde_json::to_string(&database.audit_entries()).expect("audit serializes");
    assert!(
        !audit_text.contains(canary),
        "audit journal echoed caller table id"
    );
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;

    // 4. `table` narrows `predicted_cells` in a batch read: 151 days * 51 cells
    // fits once, fails twice (15,402 > 10,000) and fails twice for `table=category`
    // (15,100 > 10,000), while `table=_total` predicts 302 cells and succeeds.
    let cap_db = TestDatabase::create(2).await;
    let (migration, migration_task) = cap_db.connect_migration().await;
    let compiled = Arc::new(cap_registry());
    cap_db.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &cap_db.runtime_role)
        .await
        .expect("cap schema installs");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &cap_db.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            package_id: PACKAGE_ID,
            database_id: DATABASE_ID,
            label: "package-statistics-table-cap-1",
        },
    )
    .await
    .expect("cap identity initializes");
    migration_task.abort();
    let cap_app = statistics_router(
        cap_db.runtime_config.build_pool().expect("pool builds"),
        compiled,
        identity,
        RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives"),
        cap_db.audit(
            AuditProfile::production_from_secret_bytes(vec![0x7f; 32].into())
                .expect("audit profile is keyed"),
        ),
        Arc::new(std::sync::Mutex::new(Vec::new())),
        None,
    );
    let today = Utc::now().date_naive();
    let from = today
        .checked_sub_days(Days::new(150))
        .expect("151-day range start");
    let base_item = json!({
        "dataset": "daily-by-category",
        "operation": "read-live",
        "accessProfile": "analyst",
        "from": from.to_string(),
        "to": today.to_string()
    });
    let mut category_item = base_item.clone();
    category_item["table"] = json!("category");
    let category_batch = batch_read(
        &cap_app,
        claims("analyst", true),
        json!([category_item.clone(), category_item]),
    )
    .await;
    assert_eq!(category_batch.status(), StatusCode::BAD_REQUEST);

    let mut total_item = base_item;
    total_item["table"] = json!("_total");
    let total_batch = batch_read(
        &cap_app,
        claims("analyst", true),
        json!([total_item.clone(), total_item]),
    )
    .await;
    assert_eq!(total_batch.status(), StatusCode::OK);
    let total_results = body_json(total_batch).await["results"].clone();
    for result in total_results.as_array().expect("results") {
        assert_eq!(result["status"], 200, "{result}");
        assert_eq!(
            statistics_tables::table_ids(&result["document"]),
            vec!["_total"]
        );
        assert_eq!(
            statistics_tables::total_cells(&result["document"]).len(),
            151
        );
    }
    cap_db.assert_every_audit_request_answered_once();
    cap_db.cleanup().await;
}

/// A `manifestProjection` for the statistics fixture that labels the codes of
/// both vocabularies, projected under the publisher's profile alone.
fn labelled_statistics_source() -> Value {
    let mut source = statistics_registry_source();
    source["recordTypes"]["record"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"id":"verified","type":"boolean","required":false,"classification":"internal"}),
        );
    for profile in ["analyst", "analyst-wide", "publisher"] {
        for member in ["readableFields", "filterableFields"] {
            source["accessProfiles"][profile]["permissions"]["records"][0][member]
                .as_array_mut()
                .unwrap()
                .push(json!("verified"));
        }
    }
    source["vocabularies"]["category"]["values"] = json!(["a", "b", "not-labelled"]);
    source["statisticalDatasets"]["records-by-category"]["dimensions"] =
        json!(["category", "verified"]);
    source["statisticalDatasets"]["records-by-jurisdiction"] =
        source["statisticalDatasets"]["records-by-category"].clone();
    source["statisticalDatasets"]["records-by-jurisdiction"]["dimensions"] =
        json!(["jurisdiction"]);
    source["accessProfiles"]["publisher"]["permissions"]["datasets"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"dataset":"records-by-jurisdiction","operations":["publish","read-releases"]}),
        );
    source["manifestProjection"] = json!({
        "accessProfile": "publisher",
        "classificationCeiling": "internal",
        "catalog": {
            "baseUrl": "https://statistics.example.test",
            "title": "Statistics",
            "publisher": {"id": "statistics-office", "name": "Statistics office"}
        },
        "authorities": [{"id": "statistics-office", "name": "Statistics office"}],
        "publicServices": [{"id": "statistics-service", "title": "Statistics", "competentAuthority": "statistics-office"}],
        "datasets": [{"id": "statistics-http", "title": "Statistics", "owner": "Statistics office", "status": "active"}],
        "dataServices": [{"id": "statistics-data-service", "title": "Statistics", "endpointUrl": "https://statistics.example.test", "servesDatasets": ["statistics-http"]}],
        "vocabularies": [
            {"id": "category", "schemeIri": "https://statistics.example.test/category", "concepts": [
                {"code": "a", "label": "Health post"},
                {"code": "b", "label": {"en": "District hospital"}}
            ]},
            {"id": "jurisdiction", "schemeIri": "https://statistics.example.test/jurisdiction", "concepts": [
                {"code": "north", "label": "unreachable-label-canary"}
            ]}
        ]
    });
    source
}

/// A caller holding only `read-releases` reads the label of every authored
/// code of its dataset's dimensions, and nothing about a dataset it cannot
/// reach. Labels are configuration: they move neither the definition digest
/// nor a stored release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_reader_reads_the_labels_of_its_dataset_codes_only() {
    let source = labelled_statistics_source();
    let labelled = compile_statistics_registry(source.clone());
    let mut unlabelled_source = source.clone();
    unlabelled_source
        .as_object_mut()
        .unwrap()
        .remove("manifestProjection");
    let unlabelled = compile_statistics_registry(unlabelled_source);
    assert_eq!(
        labelled.statistical_datasets()["records-by-category"].definition_digest,
        unlabelled.statistical_datasets()["records-by-category"].definition_digest,
        "a label never enters the definition digest"
    );

    let (database, app, prior) = dry_run_fixture(source, "package-statistics-labels-1").await;
    let metadata = get_json(
        &app,
        "/v1/registry?accessProfile=reader",
        claims("reader", false),
    )
    .await;
    assert_eq!(metadata["recordTypes"], json!([]), "no Record access");
    let datasets = metadata["statisticalDatasets"].as_array().unwrap();
    assert_eq!(datasets.len(), 1);
    assert_eq!(datasets[0]["id"], "records-by-category");
    assert_eq!(
        datasets[0]["dimensions"],
        json!([
            {
                "field": "category",
                "vocabulary": "category",
                "codes": ["a", "b", "not-labelled"],
                "codeLabels": {
                    "a": "Health post",
                    "b": "District hospital",
                    "not-labelled": "Not labelled"
                }
            },
            {"field": "verified", "vocabulary": "boolean", "codes": ["false", "true", "_U"]}
        ])
    );
    assert!(!metadata.to_string().contains("unreachable-label-canary"));

    let publisher = get_json(
        &app,
        "/v1/registry?accessProfile=publisher",
        claims("publisher", false),
    )
    .await;
    assert!(
        publisher.to_string().contains("unreachable-label-canary"),
        "the fixture labels the dataset the reader cannot reach"
    );

    let published = publish(
        &app,
        &prior,
        "labels-release",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(published.status(), StatusCode::CREATED);
    let release = get_json(
        &app,
        &format!("/v1/statistics/records-by-category/releases/{prior}?accessProfile=reader"),
        claims("reader", false),
    )
    .await;
    assert!(!release.to_string().contains("Health post"), "{release}");
    database.cleanup().await;
}

/// Half the pool computes statistics at once. The next computation answers
/// 503 at once while a stored release still reads. An abandoned computation
/// stops its statement before its permit returns, and the other permits return
/// when their computations end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_engine_refuses_the_next_computation_and_still_reads_releases() {
    let database = TestDatabase::create(4).await;
    let (migration, migration_task) = database.connect_migration().await;
    let compiled = Arc::new(compiled_registry());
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
            label: "package-statistics-busy-1",
        },
    )
    .await
    .expect("runtime identity initializes");
    migration_task.abort();
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
    let today = Utc::now().date_naive();
    let prior_date = today
        .with_day(1)
        .unwrap()
        .checked_sub_days(Days::new(1))
        .unwrap();
    let prior = month_code(prior_date);
    seed_records(&pool, lock_key, &identity, &compiled, today, prior_date).await;
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x7d; 32].into())
            .expect("audit profile is keyed"),
    );
    // The lock wait outlasts the test, so the blocked computations hold their
    // permits until the blocker releases them.
    let statistics = PostgresStatisticsService::new(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(30),
        audit.clone(),
    );
    let table = format!(
        "registry_data.{}",
        quote_identifier(&compiled.entities()["record"].physical_table)
    );
    let app = statistics_router_over(pool, compiled, identity, lock_key, audit, statistics);
    let first = publish(
        &app,
        &prior,
        "busy-first",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(first.status(), StatusCode::CREATED);

    let (mut blocker, blocker_task) = database.connect_migration().await;
    let blocker_transaction = blocker.transaction().await.expect("blocker begins");
    blocker_transaction
        .batch_execute(&format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
        .await
        .expect("the computations are deterministically blocked");
    let live_uri = format!(
        "/v1/statistics/records-by-category:live?accessProfile=analyst-wide&from={prior}&to={prior}"
    );
    let deadline = || Some(tokio::time::Instant::now() + Duration::from_secs(25));
    let compute = || {
        let app = app.clone();
        let uri = live_uri.clone();
        let deadline = deadline();
        tokio::spawn(async move {
            send_with_deadline(
                &app,
                Method::GET,
                &uri,
                Some(claims("analyst-wide", false)),
                &[],
                Vec::new(),
                deadline,
            )
            .await
        })
    };
    // The backends whose computation waits for the locked table.
    let waiting_backends = || async {
        database
            .admin
            .query(
                "SELECT DISTINCT pid FROM pg_catalog.pg_locks
                  WHERE NOT granted AND relation = $1::text::regclass",
                &[&table],
            )
            .await
            .expect("lock waits read")
            .iter()
            .map(|row| row.get::<_, i32>(0))
            .collect::<BTreeSet<_>>()
    };
    let mut computing = vec![compute(), compute()];
    tokio::time::timeout(Duration::from_secs(30), async {
        while waiting_backends().await.len() != 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("two computations hold the limit of a pool of four");
    let first_backends = waiting_backends().await;

    let dry_run_uri = format!(
        "/v1/statistics/records-by-category/releases/{prior}/versions:dry-run?accessProfile=publisher"
    );
    let publish_uri = format!(
        "/v1/statistics/records-by-category/releases/{prior}/versions?accessProfile=publisher"
    );
    let json_body = ("content-type", "application/json");
    let key = ("idempotency-key", "busy-second");
    for (method, uri, profile, headers, body, operation) in [
        (
            Method::GET,
            &live_uri,
            "analyst-wide",
            Vec::new(),
            Vec::new(),
            "read-live",
        ),
        (
            Method::POST,
            &dry_run_uri,
            "publisher",
            vec![json_body],
            br#"{"status":"final"}"#.to_vec(),
            "dry-run-release",
        ),
        (
            Method::POST,
            &publish_uri,
            "publisher",
            vec![json_body, key],
            br#"{"status":"final"}"#.to_vec(),
            "publish-release",
        ),
    ] {
        let busy = send_with_deadline(
            &app,
            method,
            uri,
            Some(claims(profile, false)),
            &headers,
            body,
            deadline(),
        )
        .await;
        assert_eq!(
            busy.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{operation}"
        );
        assert_eq!(busy.headers()["retry-after"], "1", "{operation}");
        assert_eq!(body_json(busy).await["code"], "source.unavailable");
        let records = database.audit_records();
        let terminal = records.last().unwrap();
        assert_eq!(terminal["phase"], "terminal");
        assert_eq!(terminal["outcome"], "refused");
        assert_eq!(
            terminal["operationId"],
            format!("statistics.records-by-category.{operation}")
        );
    }
    for uri in [
        format!("/v1/statistics/records-by-category/releases/{prior}?accessProfile=reader"),
        "/v1/statistics/records-by-category/releases?accessProfile=reader".to_owned(),
    ] {
        get_json(&app, &uri, claims("reader", false)).await;
    }

    // The caller of one computation goes away. Its statement stops while the
    // table is still locked, and only then is the next computation admitted.
    let abandoned = computing.remove(0);
    abandoned.abort();
    assert!(abandoned.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let replacement = compute();
            while !replacement.is_finished() {
                let waiting = waiting_backends().await;
                assert!(waiting.len() <= 2, "{waiting:?} compute at once");
                if waiting.len() == 2 && waiting != first_backends {
                    computing.push(replacement);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                replacement.await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the abandoned computation gives its place back");

    blocker_transaction
        .rollback()
        .await
        .expect("blocker releases");
    blocker_task.abort();
    for computation in computing {
        assert_eq!(computation.await.unwrap().status(), StatusCode::OK);
    }
    let openapi = openapi_for(&app, "publisher", false).await;
    for (path, method, computes) in [
        ("releases/{period}/versions", "post", true),
        ("releases/{period}/versions:dry-run", "post", true),
        ("releases/{period}", "get", false),
        (
            "releases/{period}/versions/{version}/withdrawal",
            "post",
            false,
        ),
    ] {
        let path = format!("/v1/statistics/records-by-category/{path}");
        let refusal = &openapi["paths"][&path][method]["responses"]["503"];
        assert!(refusal.is_object(), "{path}");
        assert_eq!(
            refusal["headers"].get("Retry-After").is_some(),
            computes,
            "{path}"
        );
    }
    // The refused publication spent no idempotency key and the permits are
    // free again.
    let retried = publish(
        &app,
        &prior,
        "busy-second",
        "final",
        claims("publisher", false),
    )
    .await;
    assert_eq!(retried.status(), StatusCode::CREATED);
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}
