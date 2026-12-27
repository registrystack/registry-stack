// SPDX-License-Identifier: Apache-2.0
#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/action_evidence_provider.rs"]
#[allow(dead_code)]
mod action_evidence_provider;
#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;
#[path = "support/source_bytes.rs"]
mod source_bytes;

use action_evidence_provider::EvidenceProvider;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use postgres_harness::TestDatabase;
use registry_breg as breg;
use registry_breg::{
    action_evidence::ActionEvidenceEvaluator,
    api::{
        router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture,
        VerifiedClaimValue, VerifiedRequestClaims,
    },
    compiler::{compile_project_with_assets, CompileProfile},
    contract::{parse_project_yaml, ModuleAssetSource},
    correlation::RequestCorrelation,
    cursor::CursorCodec,
    mutation::MutationFaultPoint,
    postgres::{
        initialize_compiled_registry_state_for_test, install_compiled_schema,
        ExpectedRegistryIdentity, PostgresRecordMutationService, PostgresRecordReadService,
        RegistryLockKey, RegistryStateTestIdentity, RuntimePool,
    },
};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tower::Service as _;
use zeroize::Zeroizing;

const PACKAGE: &str = "farmer-landholding-evidence";
const ACTION: &str = "/v1/actions/register-landholding";

async fn setup(
    source: Option<&str>,
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    setup_with_age(source, 60).await
}

async fn setup_with_age(
    source: Option<&str>,
    maximum_age: u64,
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    setup_with_options(source, maximum_age, false).await
}

async fn setup_with_local_get(
    source: Option<&str>,
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    setup_with_options(source, 60, true).await
}

async fn setup_with_options(
    source: Option<&str>,
    maximum_age: u64,
    local_get: bool,
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    setup_edited(source, maximum_age, local_get, |_| {}).await
}

async fn setup_edited(
    source: Option<&str>,
    maximum_age: u64,
    local_get: bool,
    edit: impl FnOnce(&mut Value),
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    let database = TestDatabase::create(1).await;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/farmer-landholding-evidence");
    let mut project =
        parse_project_yaml(&std::fs::read(root.join("registry.yaml")).unwrap()).unwrap();
    let mut document: serde_json::Value =
        serde_json::from_slice(&source_bytes::source_bytes(&project)).unwrap();
    document["recordTypes"].as_object_mut().unwrap().insert("local-register".to_owned(), json!({"route":"local-registers", "primaryDataset":"farmer-landholding-evidence", "mutationMode":"mutable",
        "fields":[
            {"id":"zone", "type":"string", "maximumLength":32,"required":true,"classification":"restricted"},
            {"id":"active", "type":"boolean", "required":true,"classification":"restricted"},
            {"id":"checked", "type":"boolean", "required":true,"classification":"restricted"}
        ]
    }));
    document["actions"]["register-landholding"]["inputs"].as_array_mut().unwrap().push(json!({
        "id":"local-register", "apiName":"localRegister", "type":"reference", "target":"local-register", "required":true,"classification":"restricted"
    }));
    document["actions"]["register-landholding"]["plan"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("local-register"));
    document["actions"]["register-landholding"]["commitGuards"]["targets"] =
        json!([{"input":"local-register","when":{"field":"active","equals":true}}]);
    document["actions"]["register-landholding"]["plan"]["writes"].as_array_mut().unwrap().push(json!({
        "id":"local-register", "target":{"fromInput":"local-register"},"operation":"patch","fields":["checked"]
    }));
    document["accessProfiles"]["landholding-registrar"]["permissions"]["actions"][0]["targets"].as_array_mut().unwrap().push(json!({
        "recordType":"local-register", "rowBoundaries":[{"field":"zone","claim":"zone","operator":"equals"}]
    }));
    if local_get {
        document["accessProfiles"]["landholding-registrar"]["permissions"]["records"] = json!([{
            "recordType":"local-register", "operations":["get"],
            "readableFields":["active","zone"],
            "rowBoundaries":[{"field":"zone","claim":"zone","operator":"equals"}]
        }]);
    }
    edit(&mut document);
    project = parse_project_yaml(&serde_json::to_vec(&document).unwrap()).unwrap();
    for action in &mut project.actions {
        for capability in &mut action.evidence {
            capability.maximum_observation_age_seconds = maximum_age;
        }
    }
    let assets = [
        "scripts/register-landholding.rhai",
        "scripts/check-procedure.rhai",
        "evidence/farmer-contracts.json",
    ]
    .map(|path| ModuleAssetSource {
        module: None,
        path: path.into(),
        bytes: if path == "scripts/register-landholding.rhai" {
            source.map_or_else(
                || std::fs::read(root.join(path)).unwrap(),
                |s| s.as_bytes().to_vec(),
            )
        } else {
            std::fs::read(root.join(path)).unwrap()
        },
    });
    let registry = Arc::new(
        compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring).unwrap(),
    );
    database.provision_policy_roles(&registry).await;
    let (migration, task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: PACKAGE,
            database_id: "evidence-test",
            label: "evidence-1",
        },
    )
    .await
    .unwrap();
    drop(migration);
    task.abort();
    (database, registry, identity)
}

struct Ready;
impl ReadinessProbe for Ready {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn app(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
    provider: &EvidenceProvider,
    fault: Option<MutationFaultPoint>,
) -> (axum::Router, RuntimePool) {
    let pool = database.runtime_config.build_pool().unwrap();
    let audit =
        database.audit(AuditProfile::production_from_secret_bytes(vec![0x42; 32].into()).unwrap());
    let lock = RegistryLockKey::derive(PACKAGE).unwrap();
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x63; 32]), Duration::from_secs(300)).unwrap(),
    );
    let reads = Arc::new(PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock,
        Duration::from_secs(5),
        audit.clone(),
        cursors.clone(),
    ));
    let read_identity = ReadRuntimeIdentity {
        package_revision: identity.activation_id.clone(),
        schema_fingerprint: identity.schema_fingerprint.clone(),
    };
    let mutations = PostgresRecordMutationService::new(
        pool.clone(),
        registry.clone(),
        identity,
        "evidence-test",
        lock,
        Duration::from_secs(5),
        audit,
    )
    .with_evidence_evaluator(Arc::new(ActionEvidenceEvaluator::new(provider.client())));
    let mutations = match fault {
        Some(fault) => mutations.with_fault_for_test(fault),
        None => mutations,
    };
    (
        router(Arc::new(
            HttpService::new(registry, read_identity, reads, Arc::new(Ready), cursors)
                .with_postgres_mutations(Arc::new(mutations)),
        )),
        pool,
    )
}

async fn send(
    app: axum::Router,
    path: &str,
    key: &str,
    input: Value,
    authorized: bool,
) -> (StatusCode, Value) {
    let now = time::OffsetDateTime::now_utc();
    send_at(app, path, key, input, authorized, now).await
}

async fn send_at(
    mut app: axum::Router,
    path: &str,
    key: &str,
    input: Value,
    authorized: bool,
    now: time::OffsetDateTime,
) -> (StatusCode, Value) {
    let claims = VerifiedRequestClaims::authenticated(
        "registry_principal",
        "synthetic-registrar",
        BTreeSet::from([if authorized {
            "registry:landholding:register"
        } else {
            "registry:unrelated"
        }
        .into()]),
        Some("land-registration".into()),
        BTreeMap::from([(
            "zone".into(),
            VerifiedClaimValue::direct_string("permitted").unwrap(),
        )]),
    )
    .unwrap();
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("idempotency-key", key)
        .body(Body::from(serde_json::to_vec(&input).unwrap()))
        .unwrap();
    let correlation = RequestCorrelation::from_headers(request.headers());
    request
        .extensions_mut()
        .insert(correlation.with_request_instant(now));
    request.extensions_mut().insert(claims);
    let response = app.call(request).await.unwrap();
    let status = response.status();
    let value =
        serde_json::from_slice(&to_bytes(response.into_body(), 128 * 1024).await.unwrap()).unwrap();
    (status, value)
}
fn input(parcel: &str, category: bool) -> Value {
    json!({"input":{"farmerPrefix":"  FR ", "farmerNumber":"  12345  ", "parcelCode":parcel, "includeCategory":category}})
}
fn q(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}
async fn counts(database: &TestDatabase, registry: &registry_breg::CompiledRegistry) -> Vec<i64> {
    let row = database
        .admin
        .query_one(
            &format!(
                "SELECT
        (SELECT count(*) FROM registry_data.{}),
        (SELECT count(*) FROM registry_data.{}),
        (SELECT count(*) FROM registry_internal.registry_revisions),
        (SELECT count(*) FROM registry_internal.registry_idempotency),
        (SELECT count(*) FROM registry_internal.registry_immediate_action_applications),
        (SELECT count(*) FROM registry_internal.registry_action_evidence_uses)",
                q(&registry.entities()["landholding"].physical_table),
                q(&registry.entities()["procedure-check"].physical_table)
            ),
            &[],
        )
        .await
        .unwrap();
    (0..6).map(|index| row.get(index)).collect()
}

const TARGET: &str = "7431a75f-8e07-4859-b946-a8479bca089d";

#[tokio::test(flavor = "current_thread")]
async fn already_failed_local_guard_refuses_before_external_evidence() {
    let provider = EvidenceProvider::start().await;
    let (database, registry, identity) = setup_with_local_get(None).await;
    let entity = &registry.entities()["local-register"];
    let table = q(&entity.physical_table);
    let zone = q(&entity.fields["zone"].physical_name);
    let active = q(&entity.fields["active"].physical_name);
    let checked = q(&entity.fields["checked"].physical_name);
    database.admin.execute(&format!(
        "INSERT INTO registry_data.{table} (record_id, record_revision, record_lifecycle, active_package_revision, {zone}, {active}, {checked}) VALUES ($1, 1, 'active', $2, 'permitted', false, false)"
    ), &[&uuid::Uuid::parse_str(TARGET).unwrap(), &identity.activation_id]).await.unwrap();
    let (app, _pool) = app(&database, registry.clone(), identity, &provider, None);
    let condition = send(
        app.clone(),
        &format!("{ACTION}/target-conditions"),
        "failed-guard-condition",
        json!({"input":{"localRegister":TARGET}}),
        true,
    )
    .await;
    assert_eq!(condition.0, StatusCode::OK, "{}", condition.1);
    assert_eq!(provider.calls(), 0);

    let mut body = input("failed-guard", false);
    body["input"]["localRegister"] = json!(TARGET);
    body["preconditions"] = condition.1["preconditions"].clone();
    let before = counts(&database, &registry).await;
    let refused = send(app, ACTION, "failed-guard", body, true).await;
    assert_eq!(refused.0, StatusCode::PRECONDITION_FAILED, "{}", refused.1);
    assert_eq!(refused.1["code"], "action.guard-failed");
    assert_eq!(
        provider.calls(),
        0,
        "a guard known to be false at admission must not request Evidence"
    );
    assert_eq!(
        counts(&database, &registry).await,
        before,
        "a preflight guard refusal leaves no business write, revision, receipt, or retained Evidence"
    );
    let row = database
        .admin
        .query_one(
            &format!(
                "SELECT record_revision, {checked} FROM registry_data.{table} WHERE record_id=$1"
            ),
            &[&uuid::Uuid::parse_str(TARGET).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    assert!(!row.get::<_, bool>(1));
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

#[tokio::test(flavor = "current_thread")]
async fn final_local_target_checks_refuse_changes_during_external_wait_even_for_omitted_slots() {
    for loss in ["unchanged", "authority", "condition", "requirement"] {
        let provider = EvidenceProvider::start().await;
        let (database, registry, identity) = setup(None).await;
        let entity = &registry.entities()["local-register"];
        let table = q(&entity.physical_table);
        let zone = q(&entity.fields["zone"].physical_name);
        let active = q(&entity.fields["active"].physical_name);
        let checked = q(&entity.fields["checked"].physical_name);
        database.admin.execute(&format!(
            "INSERT INTO registry_data.{table} (record_id, record_revision, record_lifecycle, active_package_revision, {zone}, {active}, {checked}) VALUES ($1, 1, 'active', $2, 'permitted', true, false)"
        ), &[&uuid::Uuid::parse_str(TARGET).unwrap(), &identity.activation_id]).await.unwrap();
        let (app, _pool) = app(&database, registry.clone(), identity, &provider, None);
        let condition = send(
            app.clone(),
            &format!("{ACTION}/target-conditions"),
            "condition",
            json!({"input":{"localRegister":TARGET}}),
            true,
        )
        .await;
        assert_eq!(condition.0, StatusCode::OK, "{loss}: {}", condition.1);
        assert_eq!(
            provider.calls(),
            0,
            "local target condition acquisition does not disclose to Evidence"
        );
        let mut body = input(loss, false);
        body["input"]["localRegister"] = json!(TARGET);
        body["preconditions"] = condition.1["preconditions"].clone();
        let before = counts(&database, &registry).await;
        provider.pause();
        let invoke = send(app.clone(), ACTION, loss, body, true);
        let change = async {
            provider.wait_for_calls(1).await;
            // Controlled owner-side updates isolate each final check. The
            // authority/requirement probes preserve revision so a stale token
            // cannot accidentally stand in for the boundary being exercised.
            let assignment = match loss {
                "authority" => Some(format!("{zone}='withdrawn'")),
                "condition" => Some("record_revision=record_revision+1".to_owned()),
                "requirement" => Some(format!("{active}=false")),
                _ => None,
            };
            if let Some(assignment) = assignment {
                tokio::time::timeout(
                    Duration::from_secs(30),
                    database.admin.execute(
                        &format!(
                            "UPDATE registry_data.{table} SET {assignment} WHERE record_id=$1"
                        ),
                        &[&uuid::Uuid::parse_str(TARGET).unwrap()],
                    ),
                )
                .await
                .expect("remote wait holds no target lock")
                .unwrap();
            }
            provider.resume();
        };
        let (response, ()) = tokio::join!(invoke, change);
        assert_eq!(provider.calls(), 1, "{loss}");
        if loss == "unchanged" {
            assert_eq!(response.0, StatusCode::OK, "{}", response.1);
            assert_ne!(counts(&database, &registry).await, before);
        } else {
            assert_eq!(
                response.0,
                StatusCode::PRECONDITION_FAILED,
                "{loss}: {}",
                response.1
            );
            assert_eq!(
                counts(&database, &registry).await,
                before,
                "{loss}: final denial leaves no business write revision receipt idempotency result or retained Evidence"
            );
        }
        let row = database
            .admin
            .query_one(
                &format!("SELECT {checked} FROM registry_data.{table} WHERE record_id=$1"),
                &[&uuid::Uuid::parse_str(TARGET).unwrap()],
            )
            .await
            .unwrap();
        assert!(
            !row.get::<_, bool>(0),
            "the script omitted the declared patch slot"
        );
        database.assert_every_audit_request_answered_once();
        database.cleanup().await;
    }
}

/// The Evidence lifecycle looks its receipt up at admission, so the same
/// retry on a later day gets its answer there and asks Evidence nothing.
#[tokio::test(flavor = "current_thread")]
async fn an_evidence_action_answers_its_retry_when_a_today_rule_has_turned() {
    let provider = EvidenceProvider::start().await;
    let (database, registry, identity) = setup_edited(None, 60, false, |document| {
        document["project"]["timezone"] = json!("UTC");
        let action = &mut document["actions"]["register-landholding"];
        action["inputs"].as_array_mut().unwrap().extend([
            json!({"id":"opened-on","apiName":"openedOn","type":"date","required":true,"classification":"restricted"}),
            json!({"id":"late-reason","apiName":"lateReason","type":"string","maximumLength":80,"classification":"restricted",
                "requiredWhen":{"field":"opened-on","lessThan":{"today":{}}}}),
        ]);
        action["plan"]["inputs"]
            .as_array_mut()
            .unwrap()
            .extend([json!("opened-on"), json!("late-reason")]);
    })
    .await;
    let entity = &registry.entities()["local-register"];
    let table = q(&entity.physical_table);
    let zone = q(&entity.fields["zone"].physical_name);
    let active = q(&entity.fields["active"].physical_name);
    let checked = q(&entity.fields["checked"].physical_name);
    database.admin.execute(&format!(
        "INSERT INTO registry_data.{table} (record_id, record_revision, record_lifecycle, active_package_revision, {zone}, {active}, {checked}) VALUES ($1, 1, 'active', $2, 'permitted', true, false)"
    ), &[&uuid::Uuid::parse_str(TARGET).unwrap(), &identity.activation_id]).await.unwrap();
    let (app, _pool) = app(&database, registry.clone(), identity, &provider, None);
    let condition = send(
        app.clone(),
        &format!("{ACTION}/target-conditions"),
        "turned-condition",
        json!({"input":{"localRegister":TARGET}}),
        true,
    )
    .await;
    assert_eq!(condition.0, StatusCode::OK, "{}", condition.1);
    let today = time::OffsetDateTime::now_utc();
    let later = today + time::Duration::days(3);
    let mut body = input("turned", false);
    body["input"]["localRegister"] = json!(TARGET);
    body["input"]["openedOn"] = json!((today + time::Duration::days(1)).date().to_string());
    body["preconditions"] = condition.1["preconditions"].clone();
    let first = send_at(app.clone(), ACTION, "turned", body.clone(), true, today).await;
    assert_eq!(first.0, StatusCode::OK, "{}", first.1);
    let written = counts(&database, &registry).await;
    let calls = provider.calls();

    let retry = send_at(app.clone(), ACTION, "turned", body.clone(), true, later).await;
    assert_eq!(retry, first);
    let mut changed = body.clone();
    changed["input"]["parcelCode"] = json!("another");
    let changed = send_at(app.clone(), ACTION, "turned", changed, true, later).await;
    assert_eq!(changed.0, StatusCode::CONFLICT, "{}", changed.1);
    assert_eq!(changed.1["code"], "idempotency.key-reused");
    let new = send_at(app, ACTION, "turned-new", body, true, later).await;
    assert_eq!(new.0, StatusCode::UNPROCESSABLE_ENTITY, "{}", new.1);
    assert_eq!(new.1["code"], "field.rule-failed", "{}", new.1);

    assert_eq!(counts(&database, &registry).await, written);
    assert_eq!(provider.calls(), calls, "no later request asks Evidence");
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

/// Add areas, the registrar's assignments to them, and visits that name two
/// areas. Three Actions set both areas of a visit under a boundary over both.
/// `move-visit` needs no Evidence, `redirect-visit` has the farmer confirmed
/// active by commit Evidence, and the plan of `register-landholding` becomes
/// one that asks for Evidence itself ([`VISIT_PLAN`]). Each has a guard on
/// `cleared`, a field no caller reads, and a visit that becomes `sealed` is
/// withheld from the registrar.
fn add_visits(document: &mut Value) {
    document["recordTypes"]["area"] = json!({
        "route":"areas", "primaryDataset":"farmer-landholding-evidence", "mutationMode":"mutable",
        "classification":"internal", "hierarchy":{"parent":"parent"},
        "fields":[
            {"id":"name", "type":"string", "maximumLength":32,"required":true,"classification":"internal"},
            {"id":"parent", "type":"reference", "target":"area", "required":false,"classification":"internal"}
        ]
    });
    document["recordTypes"]["area-assignment"] = json!({
        "route":"area-assignments", "primaryDataset":"farmer-landholding-evidence", "mutationMode":"mutable",
        "classification":"internal",
        "membership":{"key":"area", "principal":"officer", "active":"active", "profiles":["landholding-registrar"]},
        "fields":[
            {"id":"area", "type":"reference", "target":"area", "required":true,"classification":"internal"},
            {"id":"officer", "type":"string", "maximumLength":64,"required":true,"classification":"internal"},
            {"id":"active", "type":"boolean", "required":true,"classification":"internal"}
        ]
    });
    document["recordTypes"]["visit"] = json!({
        "route":"visits", "primaryDataset":"farmer-landholding-evidence", "mutationMode":"mutable",
        "classification":"restricted",
        "fields":[
            {"id":"home-area", "type":"reference", "target":"area", "required":true,"classification":"restricted"},
            {"id":"host-area", "type":"reference", "target":"area", "required":true,"classification":"restricted"},
            {"id":"sealed", "type":"boolean", "required":true,"classification":"restricted"},
            {"id":"zone", "type":"string", "maximumLength":32,"required":true,"classification":"restricted"},
            {"id":"cleared", "type":"boolean", "required":true,"classification":"restricted"}
        ],
        "disclosureConditions":{
            "hide-sealed":{"when":{"field":"sealed", "equals":true}, "withhold":"record", "exemptProfiles":["landholding-reader"]}
        }
    });
    document["actions"]["redirect-visit"] = json!({
        "execution":{"mode":"immediate"},
        "inputs":[
            {"id":"visit", "apiName":"visit", "type":"reference", "target":"visit", "required":true,"classification":"internal"},
            {"id":"home-area", "apiName":"homeArea", "type":"reference", "target":"area", "required":true,"classification":"internal"},
            {"id":"host-area", "apiName":"hostArea", "type":"reference", "target":"area", "required":true,"classification":"internal"},
            {"id":"sealed", "apiName":"sealed", "type":"boolean", "required":true,"classification":"internal"},
            {"id":"zone", "apiName":"zone", "type":"string", "maximumLength":32,"required":true,"classification":"internal"},
            {"id":"farmer-number", "apiName":"farmerNumber", "type":"string", "maximumLength":64,"required":true,"classification":"restricted"}
        ],
        "commitGuards":{"targets":[{"input":"visit", "when":{"field":"cleared", "equals":true}}], "evidence":[{
            "id":"farmer-status", "provider":"farmer-registry", "requirement":"urn:example:farmer:status-v1",
            "subjects":{"farmer":{"profile":"farmer-number-v1", "selectors":{"farmer-number":{"type":"input", "input":"farmer-number"}}}},
            "when":{"output":"active", "equals":true}, "maximumObservationAgeSeconds":60
        }]},
        "plan":{"type":"fixed", "effects":[{
            "id":"patch-visit", "target":{"fromInput":"visit"}, "operation":"patch",
            "set":{"home-area":{"fromInput":"home-area"}, "host-area":{"fromInput":"host-area"}, "sealed":{"fromInput":"sealed"}, "zone":{"fromInput":"zone"}}
        }]}
    });
    let mut unverified = document["actions"]["redirect-visit"].clone();
    unverified["inputs"].as_array_mut().unwrap().pop();
    unverified["commitGuards"]
        .as_object_mut()
        .unwrap()
        .remove("evidence");
    document["actions"]["move-visit"] = unverified;
    let mut planned = document["actions"]["redirect-visit"].clone();
    planned["commitGuards"]
        .as_object_mut()
        .unwrap()
        .remove("evidence");
    planned["evidence"] = json!([{
        "id":"farmer-status", "provider":"farmer-registry", "requirement":"urn:example:farmer:status-v1",
        "subjects":{"farmer":{"profile":"farmer-number-v1"}}, "outputs":["active"], "maximumObservationAgeSeconds":60
    }]);
    planned["plan"] = json!({
        "type":"scripted", "actionPlan":"register-landholding-plan",
        "inputs":["visit","home-area","host-area","sealed","zone","farmer-number"],
        "writes":[{
            "id":"patch-visit", "target":{"fromInput":"visit"}, "operation":"patch",
            "fields":["home-area","host-area","sealed","zone"]
        }],
        "refusals":[{"code":"farmer-inactive", "label":"Farmer is not active."}]
    });
    document["actions"]["register-landholding"] = planned;
    let grants = document["accessProfiles"]["landholding-registrar"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap();
    grants.retain(|grant| grant["action"] != "register-landholding");
    for action in ["redirect-visit", "move-visit", "register-landholding"] {
        grants.push(json!({
            "action":action, "operations":["invoke"],
            "targets":[
                {"recordType":"visit", "rowBoundaries":[
                    {"within":"area", "fields":["home-area","host-area"], "membership":"area-assignment"},
                    {"field":"zone", "claim":"zone", "operator":"equals"}
                ]},
                {"recordType":"area", "rowBoundaries":"unrestricted"}
            ],
            "results":["patch-visit"]
        }));
    }
}

/// Writes both areas of a visit once Evidence confirms the farmer active.
const VISIT_PLAN: &str = r#"fn plan(ctx) {
    let subjects = #{farmer: #{"farmer-number": ctx.inputs["farmer-number"]}};
    let status = evidence::resolve("farmer-status", subjects);
    if !status.active {
        return #{refusal: #{code: "farmer-inactive"}};
    }
    #{effects: [#{id: "patch-visit", set: #{
        "home-area": #{fromInput: "home-area"},
        "host-area": #{fromInput: "host-area"},
        "sealed": ctx.inputs["sealed"],
        "zone": ctx.inputs["zone"]
    }}]}
}
"#;

/// The areas and the visit that [`add_visits`] made room for.
struct Visits {
    /// The area assigned to the registrar.
    held: uuid::Uuid,
    /// An area below it.
    inner: uuid::Uuid,
    /// An area out of the registrar's reach.
    other: uuid::Uuid,
    visit: uuid::Uuid,
}

async fn seed_visits(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
) -> Visits {
    let [held, inner, other, assignment, visit] = std::array::from_fn(|_| uuid::Uuid::new_v4());
    let entity = |id: &str| &registry.entities()[id];
    let column = |id: &str, field: &str| q(&entity(id).fields[field].physical_name);
    for (id, fields, values) in [
        (
            "area",
            vec!["name", "parent"],
            format!(
                "('{held}', $1, 'Held', NULL), ('{inner}', $1, 'Inner', '{held}'), ('{other}', $1, 'Other', NULL)"
            ),
        ),
        (
            "area-assignment",
            vec!["area", "officer", "active"],
            format!("('{assignment}', $1, '{held}', 'synthetic-registrar', true)"),
        ),
        (
            "visit",
            vec!["home-area", "host-area", "sealed", "zone", "cleared"],
            format!("('{visit}', $1, '{held}', '{held}', false, 'permitted', true)"),
        ),
    ] {
        let columns = fields
            .iter()
            .map(|field| format!(", {}", column(id, field)))
            .collect::<String>();
        database
            .admin
            .execute(
                &format!(
                    "INSERT INTO registry_data.{} (record_id, active_package_revision{columns}) VALUES {values}",
                    q(&entity(id).physical_table)
                ),
                &[&identity.activation_id],
            )
            .await
            .unwrap();
    }
    Visits {
        held,
        inner,
        other,
        visit,
    }
}

/// Decides the guard on the visit, which no answer discloses.
async fn set_cleared(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
    cleared: bool,
) {
    let visit = &registry.entities()["visit"];
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{} SET {} = $1",
                q(&visit.physical_table),
                q(&visit.fields["cleared"].physical_name)
            ),
            &[&cleared],
        )
        .await
        .unwrap();
}

/// Requests one Action on the visit: its write leaves the area or the zone,
/// becomes withheld, or stays permitted.
struct VisitRequests {
    app: axum::Router,
    action: &'static str,
    visits: Visits,
    preconditions: Value,
}

impl VisitRequests {
    async fn new(app: axum::Router, action: &'static str, visits: Visits) -> Self {
        let condition = send(
            app.clone(),
            &format!("/v1/actions/{action}/target-conditions"),
            "visit-condition",
            json!({"input":{"visit":visits.visit}}),
            true,
        )
        .await;
        assert_eq!(condition.0, StatusCode::OK, "{}", condition.1);
        Self {
            app,
            action,
            visits,
            preconditions: condition.1["preconditions"].clone(),
        }
    }

    /// Sends the permitted write with the inputs in `changed` in place of its own.
    async fn send(&self, key: &str, changed: Value) -> (StatusCode, Value) {
        let mut input = json!({
            "visit":self.visits.visit, "homeArea":self.visits.held, "hostArea":self.visits.inner,
            "sealed":false, "zone":"permitted"
        });
        for (name, value) in changed.as_object().unwrap() {
            input[name] = value.clone();
        }
        if self.action != "move-visit" {
            input["farmerNumber"] = json!("12345");
        }
        let (status, mut body) = send(
            self.app.clone(),
            &format!("/v1/actions/{}", self.action),
            key,
            json!({"input":input, "preconditions":self.preconditions}),
            true,
        )
        .await;
        // Every answer has its own trace.
        body.as_object_mut().unwrap().remove("traceId");
        (status, body)
    }

    /// The refused writes, by name: one leaves the area through its second
    /// field, one becomes withheld from the registrar, and one leaves the zone
    /// that the row boundary compares with a claim.
    fn refused(&self) -> [(&'static str, Value); 3] {
        [
            ("leaves", json!({"hostArea":self.visits.other})),
            ("sealed", json!({"sealed":true})),
            ("elsewhere", json!({"zone":"elsewhere"})),
        ]
    }
}

/// A write outside the caller's row boundary, memberships or disclosure answers
/// `403 write.outside-boundary` before the guards of an immediate Action, and
/// before the request for its commit Evidence.
#[tokio::test(flavor = "current_thread")]
async fn write_refusals_the_request_decides_precede_the_guards() {
    for (action, calls) in [("move-visit", 0), ("redirect-visit", 1)] {
        let provider = EvidenceProvider::start().await;
        let (database, registry, identity) =
            setup_edited(Some(VISIT_PLAN), 60, false, add_visits).await;
        let visits = seed_visits(&database, &registry, &identity).await;
        let (app, _pool) = app(&database, registry.clone(), identity, &provider, None);
        let requests = VisitRequests::new(app, action, visits).await;
        for (name, changed) in requests.refused() {
            let mut answers = Vec::new();
            for cleared in [true, false] {
                set_cleared(&database, &registry, cleared).await;
                let key = format!("{name}-{cleared}");
                let answer = requests.send(&key, changed.clone()).await;
                assert_eq!(
                    answer.0,
                    StatusCode::FORBIDDEN,
                    "{action} {key}: {}",
                    answer.1
                );
                assert_eq!(answer.1["code"], "write.outside-boundary");
                answers.push(answer);
            }
            assert_eq!(answers[0], answers[1], "{action} {name}");
        }
        let guarded = requests.send("guarded", json!({})).await;
        assert_eq!(guarded.0, StatusCode::PRECONDITION_FAILED, "{}", guarded.1);
        assert_eq!(provider.calls(), 0, "{action}");

        set_cleared(&database, &registry, true).await;
        let applied = requests.send("applied", json!({})).await;
        assert_eq!(applied.0, StatusCode::OK, "{action}: {}", applied.1);
        assert_eq!(provider.calls(), calls, "{action}");
        database.assert_every_audit_request_answered_once();
        database.cleanup().await;
    }
}

/// The rows of a plan that needs Evidence are known only after the guards
/// passed, so the same refusals answer `412 precondition.failed`, like a guard.
#[tokio::test(flavor = "current_thread")]
async fn write_refusals_that_wait_for_evidence_answer_like_a_guard() {
    let provider = EvidenceProvider::start().await;
    let (database, registry, identity) =
        setup_edited(Some(VISIT_PLAN), 60, false, add_visits).await;
    let visits = seed_visits(&database, &registry, &identity).await;
    let (app, _pool) = app(&database, registry.clone(), identity, &provider, None);
    let requests = VisitRequests::new(app, "register-landholding", visits).await;
    let mut calls = 0;
    for (name, changed) in requests.refused() {
        let mut answers = Vec::new();
        for cleared in [true, false] {
            set_cleared(&database, &registry, cleared).await;
            let key = format!("{name}-{cleared}");
            let answer = requests.send(&key, changed.clone()).await;
            assert_eq!(
                answer.0,
                StatusCode::PRECONDITION_FAILED,
                "{key}: {}",
                answer.1
            );
            calls += usize::from(cleared);
            assert_eq!(provider.calls(), calls, "{key}");
            answers.push(answer);
        }
        assert_eq!(answers[0], answers[1], "{name}");
    }
    set_cleared(&database, &registry, true).await;
    let applied = requests.send("applied", json!({})).await;
    assert_eq!(applied.0, StatusCode::OK, "{}", applied.1);
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_second_field_that_would_leave_the_area_refuses_before_external_evidence() {
    let provider = EvidenceProvider::start().await;
    let (database, registry, identity) =
        setup_edited(Some(VISIT_PLAN), 60, false, add_visits).await;
    let visits = seed_visits(&database, &registry, &identity).await;
    let (app, _pool) = app(&database, registry.clone(), identity, &provider, None);
    let requests = VisitRequests::new(app, "redirect-visit", visits).await;

    // The home area stays in reach and admits the visit. The host area is the
    // one that leaves.
    let before = counts(&database, &registry).await;
    let refused = requests
        .send("visit-leaves", json!({"hostArea":requests.visits.other}))
        .await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN, "{}", refused.1);
    assert_eq!(refused.1["code"], "write.outside-boundary");
    assert_eq!(
        provider.calls(),
        0,
        "a write the caller may not make must not request Evidence"
    );
    assert_eq!(counts(&database, &registry).await, before);

    let applied = requests.send("visit-stays", json!({})).await;
    assert_eq!(applied.0, StatusCode::OK, "{}", applied.1);
    assert_eq!(provider.calls(), 1);
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}
