// SPDX-License-Identifier: Apache-2.0

//! Live PostgreSQL 17 integration tests for read-only dry-run Action
//! availability (`POST /v1/actions/{action}/availability`, #3524) and inline
//! availability on record `GET` and `List` (#3052 amendment + #3524 D9).

#![cfg(feature = "postgres-test")]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use chrono::Days;
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedClaimValue,
    VerifiedRequestClaims,
};
use registry_breg::compiler::{compile_project, compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_json, ModuleAssetSource};
use registry_breg::cursor::CursorCodec;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema, ExpectedRegistryIdentity,
    PostgresRecordMutationService, PostgresRecordReadService, RegistryLockKey,
    RegistryStateTestIdentity, RuntimePool,
};
use registry_breg::predicate::registry_local_date;
use registry_platform_audit::AuditProfile;
use serde_json::{json, Map, Value};
use tower::Service as _;
use zeroize::Zeroizing;

const INSTANCE_ID: &str = "action-availability-instance";
const DATABASE_ID: &str = "action-availability-database";
const PRINCIPAL: &str = "action-availability-principal";
const PURPOSE: &str = "case-management";
const NOTE_SENTINEL: &str = "SENTINEL-AVAILABILITY-NOTE-991122";
const SENSITIVE_SENTINEL: &str = "SENTINEL-SENSITIVE-VALUE-445566";

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn test_cursor_codec() -> Arc<CursorCodec> {
    Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x63; 32]), Duration::from_secs(300))
            .expect("test cursor key is valid"),
    )
}

fn claims(zone: &str, scopes: &[&str], purpose: Option<&str>) -> VerifiedRequestClaims {
    let mut direct_claims = BTreeMap::new();
    direct_claims.insert(
        "jurisdiction".to_owned(),
        VerifiedClaimValue::direct_string(zone).expect("direct claim"),
    );
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        PRINCIPAL,
        scopes
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect::<BTreeSet<_>>(),
        purpose.map(str::to_owned),
        direct_claims,
    )
    .expect("verified claims")
}

fn clerk_claims(zone: &str) -> VerifiedRequestClaims {
    claims(
        zone,
        &["records:read", "records:write", "actions:invoke"],
        Some(PURPOSE),
    )
}

fn officer_claims(zone: &str) -> VerifiedRequestClaims {
    claims(zone, &["records:read", "actions:officer"], Some(PURPOSE))
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    caller: VerifiedRequestClaims,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::from(body))
        .expect("request builds");
    for (name, value) in headers {
        request.headers_mut().append(
            HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    request.extensions_mut().insert(caller);
    let mut app = app.clone();
    app.call(request).await.expect("router responds")
}

struct Resp {
    status: StatusCode,
    cache_control: Option<String>,
    etag: Option<String>,
    body: Value,
}

async fn read_resp(response: axum::response::Response) -> Resp {
    let status = response.status();
    let cache_control = response
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .expect("body reads");
    let body = serde_json::from_slice(&bytes).expect("JSON body parses");
    Resp {
        status,
        cache_control,
        etag,
        body,
    }
}

async fn build_app(
    database: &TestDatabase,
    project_json: Value,
    assets: &[ModuleAssetSource],
    package_id: &str,
) -> (
    axum::Router,
    RuntimePool,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    let bytes = serde_json::to_vec(&project_json).expect("project JSON serializes");
    let project = parse_project_json(&bytes).expect("project JSON parses");
    let compiled = Arc::new(if assets.is_empty() {
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles")
    } else {
        compile_project_with_assets(&project, &[], assets, CompileProfile::Authoring)
            .expect("project with assets compiles")
    });

    let (migration, migration_task) = database.connect_migration().await;
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs compiled schema");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            package_id,
            database_id: DATABASE_ID,
            label: "action-availability-package-1",
        },
    )
    .await
    .expect("migration initializes state");
    migration_task.abort();

    let pool = database.runtime_config.build_pool().expect("pool builds");
    let cursors = test_cursor_codec();
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x7d; 32].into())
            .expect("audit profile builds"),
    );
    let lock_key = RegistryLockKey::derive(package_id).expect("lock key derives");
    let records = PostgresRecordReadService::new(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit.clone(),
        cursors.clone(),
    );
    let mutations = PostgresRecordMutationService::new(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        INSTANCE_ID,
        lock_key,
        Duration::from_secs(2),
        audit,
    );
    let read_identity = ReadRuntimeIdentity {
        package_revision: identity.activation_id.clone(),
        schema_fingerprint: identity.schema_fingerprint.clone(),
    };
    let http_service = HttpService::new(
        compiled.clone(),
        read_identity,
        Arc::new(records),
        Arc::new(AlwaysReady),
        cursors,
    )
    .with_postgres_mutations(Arc::new(mutations));
    let app = router(Arc::new(http_service));
    (app, pool, compiled, identity)
}

async fn create_record(
    app: &axum::Router,
    route: &str,
    caller: VerifiedRequestClaims,
    domain_data: Value,
    idem_key: &str,
) -> (String, u64) {
    let payload = json!({ "data": domain_data });
    let resp = read_resp(
        send(
            app,
            Method::POST,
            &format!("/v1/records/{route}"),
            caller,
            &[
                ("content-type", "application/json"),
                ("idempotency-key", idem_key),
            ],
            serde_json::to_vec(&payload).expect("create payload serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(resp.status, StatusCode::CREATED, "{}", resp.body);
    let id = resp.body["data"]["recordId"]
        .as_str()
        .expect("recordId")
        .to_owned();
    let rev = resp.body["data"]["revisionId"]
        .as_str()
        .expect("revisionId")
        .parse::<u64>()
        .expect("revisionId parses");
    (id, rev)
}

async fn post_availability(
    app: &axum::Router,
    action_id: &str,
    caller: VerifiedRequestClaims,
    access_profile: Option<&str>,
    target_input: &str,
    input: Value,
) -> Resp {
    let uri = match access_profile {
        Some(profile) => format!("/v1/actions/{action_id}/availability?accessProfile={profile}"),
        None => format!("/v1/actions/{action_id}/availability"),
    };
    let payload = json!({
        "targetInput": target_input,
        "input": input,
    });
    read_resp(
        send(
            app,
            Method::POST,
            &uri,
            caller,
            &[("content-type", "application/json")],
            serde_json::to_vec(&payload).expect("availability payload serializes"),
        )
        .await,
    )
    .await
}

fn assert_no_forbidden_guard_keys(availability: &Value) {
    let obj = availability
        .as_object()
        .expect("availability is a JSON object");
    assert!(!obj.contains_key("guardReason"), "{availability}");
    assert!(!obj.contains_key("guardLabel"), "{availability}");
    assert!(!obj.contains_key("recovery"), "{availability}");
}

fn assert_no_store_no_etag(resp: &Resp) {
    assert_eq!(resp.cache_control.as_deref(), Some("no-store"));
    assert!(resp.etag.is_none(), "unexpected ETag: {:?}", resp.etag);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_authority_and_guards_enforce_ordering_disclosure_inputs_and_timezone() {
    let project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-authority-guards",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-guards.example.test",
            "timezone": "Pacific/Kiritimati"
        },
        "datasets": { "cases": {} },
        "recordTypes": {
            "case": {
                "primaryDataset": "cases",
                "route": "cases",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "string", "maximumLength": 32, "required": false, "classification": "internal" },
                    { "id": "capacity", "type": "int64", "required": true, "classification": "internal" },
                    { "id": "protection-level", "apiName": "protectionLevel", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "eligible-on", "apiName": "eligibleOn", "type": "date", "required": true, "classification": "internal" },
                    { "id": "sensitive", "type": "string", "maximumLength": 64, "classification": "internal" }
                ],
                "disclosureConditions": {
                    "hide-status": {
                        "when": { "field": "protection-level", "equals": "protected" },
                        "withhold": "fields",
                        "fields": ["status", "sensitive"],
                        "exemptProfiles": ["officer"]
                    }
                }
            }
        },
        "actions": {
            "approve-case": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "target", "type": "reference", "target": "case", "required": true, "classification": "internal" },
                    { "id": "minimum", "type": "int64", "required": true, "classification": "internal" }
                ],
                "commitGuards": {
                    "targets": [
                        { "input": "target", "revision": "unchanged" },
                        {
                            "input": "target",
                            "when": { "field": "status", "equals": "open" },
                            "reason": "case-not-open",
                            "label": "Only an open case can be approved."
                        },
                        {
                            "input": "target",
                            "when": { "field": "capacity", "atLeast": { "input": "minimum" } },
                            "reason": "below-minimum",
                            "label": "Capacity is below the requested minimum."
                        },
                        {
                            "input": "target",
                            "when": { "field": "eligible-on", "atLeast": { "today": {} } },
                            "reason": "past-eligibility",
                            "label": "Eligibility date has passed."
                        }
                    ]
                },
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "approve",
                        "target": { "fromInput": "target" },
                        "operation": "patch",
                        "set": { "status": { "value": "approved" } }
                    }]
                }
            }
        },
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "records:write", "actions:invoke"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [{
                        "recordType": "case",
                        "operations": ["create", "get", "list"],
                        "readableFields": ["jurisdiction", "status", "capacity", "protection-level", "eligible-on", "sensitive"],
                        "writableFields": ["jurisdiction", "status", "capacity", "protection-level", "eligible-on", "sensitive"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }],
                    "actions": [{
                        "action": "approve-case",
                        "operations": ["invoke"],
                        "targets": [{
                            "recordType": "case",
                            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                        }],
                        "results": ["approve"]
                    }]
                }
            },
            "officer": {
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "actions:officer"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [{
                        "recordType": "case",
                        "operations": ["get", "list"],
                        "readableFields": ["jurisdiction", "status", "capacity", "protection-level", "eligible-on", "sensitive"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }],
                    "actions": [{
                        "action": "approve-case",
                        "operations": ["invoke"],
                        "targets": [{
                            "recordType": "case",
                            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                        }],
                        "results": ["approve"]
                    }]
                }
            }
        }
    });

    let database = TestDatabase::create(8).await;
    let (app, _pool, compiled, _identity) =
        build_app(&database, project, &[], "avail-authority-guards-pkg").await;

    let local_today = registry_local_date(&compiled, time::OffsetDateTime::now_utc())
        .expect("registry local date resolves in Pacific/Kiritimati");
    let yesterday = local_today
        .checked_sub_days(Days::new(1))
        .expect("yesterday");
    let today_str = local_today.format("%Y-%m-%d").to_string();
    let yesterday_str = yesterday.format("%Y-%m-%d").to_string();

    let (open_id, open_rev) = create_record(
        &app,
        "cases",
        clerk_claims("zone-a"),
        json!({
            "jurisdiction": "zone-a",
            "status": "open",
            "capacity": 10,
            "protectionLevel": "none",
            "eligibleOn": today_str,
            "sensitive": SENSITIVE_SENTINEL
        }),
        "case-open",
    )
    .await;
    let (closed_id, _closed_rev) = create_record(
        &app,
        "cases",
        clerk_claims("zone-a"),
        json!({
            "jurisdiction": "zone-a",
            "status": "closed",
            "capacity": 10,
            "protectionLevel": "none",
            "eligibleOn": today_str
        }),
        "case-closed",
    )
    .await;
    let (protected_id, protected_rev) = create_record(
        &app,
        "cases",
        clerk_claims("zone-a"),
        json!({
            "jurisdiction": "zone-a",
            "status": "closed",
            "capacity": 10,
            "protectionLevel": "protected",
            "eligibleOn": today_str,
            "sensitive": SENSITIVE_SENTINEL
        }),
        "case-protected",
    )
    .await;
    let (past_id, _past_rev) = create_record(
        &app,
        "cases",
        clerk_claims("zone-a"),
        json!({
            "jurisdiction": "zone-a",
            "status": "open",
            "capacity": 10,
            "protectionLevel": "none",
            "eligibleOn": yesterday_str
        }),
        "case-past",
    )
    .await;

    // 1. Authority: unauthorized scope -> 403 even when guards fail.
    let unauth = post_availability(
        &app,
        "approve-case",
        claims("zone-a", &["unrelated:scope"], Some(PURPOSE)),
        None,
        "target",
        json!({ "target": closed_id, "minimum": 5 }),
    )
    .await;
    assert_eq!(unauth.status, StatusCode::FORBIDDEN, "{}", unauth.body);

    // 2. Authority: record outside caller row boundary -> concealed 404 even when guards fail.
    let out_of_zone = post_availability(
        &app,
        "approve-case",
        clerk_claims("zone-b"),
        None,
        "target",
        json!({ "target": closed_id, "minimum": 5 }),
    )
    .await;
    assert_eq!(
        out_of_zone.status,
        StatusCode::NOT_FOUND,
        "{}",
        out_of_zone.body
    );

    // 3. Guards pass (open, capacity 10 >= 5, eligibleOn == Pacific/Kiritimati local today).
    let pass = post_availability(
        &app,
        "approve-case",
        clerk_claims("zone-a"),
        None,
        "target",
        json!({ "target": open_id, "minimum": 5 }),
    )
    .await;
    assert_eq!(pass.status, StatusCode::OK, "{}", pass.body);
    assert_no_store_no_etag(&pass);
    let avail = &pass.body["availability"];
    assert_no_forbidden_guard_keys(avail);
    assert_eq!(avail["available"], json!(true), "{avail}");
    assert_eq!(avail["observedRevision"], json!(open_rev), "{avail}");
    assert!(avail["checked"]
        .as_array()
        .expect("checked array")
        .contains(&json!("guards")));

    // 4. Guards fail with disclosed code/label and no forbidden keys.
    let fail = post_availability(
        &app,
        "approve-case",
        clerk_claims("zone-a"),
        None,
        "target",
        json!({ "target": closed_id, "minimum": 5 }),
    )
    .await;
    assert_eq!(fail.status, StatusCode::OK, "{}", fail.body);
    let avail = &fail.body["availability"];
    assert_no_forbidden_guard_keys(avail);
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("guard-not-satisfied"), "{avail}");
    assert_eq!(avail["code"], json!("case-not-open"), "{avail}");
    assert_eq!(
        avail["label"],
        json!("Only an open case can be approved."),
        "{avail}"
    );

    // 5. Missing `{input}` operand -> available: null, reason: "input-required", missingInputs.
    let missing_input = post_availability(
        &app,
        "approve-case",
        clerk_claims("zone-a"),
        None,
        "target",
        json!({ "target": open_id }),
    )
    .await;
    assert_eq!(
        missing_input.status,
        StatusCode::OK,
        "{}",
        missing_input.body
    );
    let avail = &missing_input.body["availability"];
    assert_no_forbidden_guard_keys(avail);
    assert!(avail["available"].is_null(), "{avail}");
    assert_eq!(avail["reason"], json!("input-required"), "{avail}");
    assert_eq!(avail["missingInputs"], json!(["minimum"]), "{avail}");
    assert_eq!(
        avail["notChecked"]["guards"],
        json!("input-required"),
        "{avail}"
    );

    // 6. Dynamic `fields` withholding hides `status` for non-exempt clerk -> not-disclosed, no code/label.
    let withheld = post_availability(
        &app,
        "approve-case",
        clerk_claims("zone-a"),
        None,
        "target",
        json!({ "target": protected_id, "minimum": 5 }),
    )
    .await;
    assert_eq!(withheld.status, StatusCode::OK, "{}", withheld.body);
    let avail = &withheld.body["availability"];
    assert_no_forbidden_guard_keys(avail);
    assert!(avail["available"].is_null(), "{avail}");
    assert_eq!(avail["reason"], json!("not-disclosed"), "{avail}");
    assert_eq!(avail["observedRevision"], json!(protected_rev), "{avail}");
    assert!(avail.get("code").is_none(), "{avail}");
    assert!(avail.get("label").is_none(), "{avail}");

    // Exempt officer profile evaluates the guard and observes the failure.
    let exempt = post_availability(
        &app,
        "approve-case",
        officer_claims("zone-a"),
        Some("officer"),
        "target",
        json!({ "target": protected_id, "minimum": 5 }),
    )
    .await;
    assert_eq!(exempt.status, StatusCode::OK, "{}", exempt.body);
    let avail = &exempt.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("guard-not-satisfied"), "{avail}");
    assert_eq!(avail["code"], json!("case-not-open"), "{avail}");

    // 7. `{today}` guard evaluated against registry timezone (Pacific/Kiritimati).
    let past = post_availability(
        &app,
        "approve-case",
        clerk_claims("zone-a"),
        None,
        "target",
        json!({ "target": past_id, "minimum": 5 }),
    )
    .await;
    assert_eq!(past.status, StatusCode::OK, "{}", past.body);
    let avail = &past.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("guard-not-satisfied"), "{avail}");
    assert_eq!(avail["code"], json!("past-eligibility"), "{avail}");

    // Audit check: every request answered once, closed vocabulary outcome, zero record field values.
    database.assert_every_audit_request_answered_once();
    let entries = database.audit_entries();
    let serialized = serde_json::to_string(&entries).expect("audit serializes");
    assert!(
        !serialized.contains(SENSITIVE_SENTINEL),
        "sensitive record value leaked into audit log"
    );
    let outcomes: BTreeSet<String> = entries
        .iter()
        .filter_map(|e| {
            let rec = &e["record"];
            (rec["operationId"] == "actions.approve-case.availability"
                && rec["phase"] == "terminal")
                .then(|| rec["availabilityOutcome"].as_str().map(str::to_owned))
                .flatten()
        })
        .collect();
    assert!(outcomes.contains("available"), "{outcomes:?}");
    assert!(outcomes.contains("guard-not-satisfied"), "{outcomes:?}");
    assert!(outcomes.contains("input-required"), "{outcomes:?}");
    assert!(outcomes.contains("not-disclosed"), "{outcomes:?}");

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_input_rules_plan_record_rules_and_write_boundary() {
    let contracts = json!({
        "apiVersion": "id.registrystack.org/formats/evidence/client-contracts/v1",
        "kind": "EvidenceClientContracts",
        "assuranceProfile": "local",
        "audience": "urn:example:avail",
        "issuedBy": "urn:example:avail-authority",
        "providedBy": "urn:example:avail-provider",
        "definitions": [{
            "handle": "check-status",
            "requirement": "urn:example:avail:status-v1",
            "configurationRevision": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "kind": "information-requirement",
            "evidenceType": "urn:example:avail:status-evidence",
            "purpose": PURPOSE,
            "responseFormats": ["signed-jws"],
            "referenceFrameworks": ["urn:example:avail:framework"],
            "subjects": [{
                "role": "subject",
                "cardinality": "one",
                "selector": {
                    "profile": "subject-id-v1",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 128,
                    "fields": [{
                        "type": "string",
                        "name": "subject-id",
                        "minimumBytes": 1,
                        "maximumBytes": 64
                    }]
                }
            }],
            "concepts": [{
                "handle": "active",
                "concept": "urn:example:avail:active",
                "required": true,
                "form": { "type": "boolean" }
            }]
        }]
    });

    let refuse_script = r#"
fn plan(ctx) {
    if ctx.inputs["amount"] > 100 {
        return #{refusal: #{code: "amount-too-high"}};
    }
    #{effects: [#{id: "app", set: #{note: "approved"}}]}
}
"#;

    let evidence_script = r#"
fn plan(ctx) {
    let status = evidence::resolve("check-status", #{subject: #{"subject-id": "SUB-1"}});
    if !status.active {
        return #{refusal: #{code: "inactive"}};
    }
    #{effects: [#{id: "app", set: #{note: "verified"}}]}
}
"#;

    let assets = [
        ModuleAssetSource {
            module: None,
            path: "evidence/contracts.json".into(),
            bytes: serde_json::to_vec(&contracts).expect("contracts serialize"),
        },
        ModuleAssetSource {
            module: None,
            path: "scripts/refuse.rhai".into(),
            bytes: refuse_script.as_bytes().to_vec(),
        },
        ModuleAssetSource {
            module: None,
            path: "scripts/verify.rhai".into(),
            bytes: evidence_script.as_bytes().to_vec(),
        },
    ];

    let project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-stages",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-stages.example.test",
            "timezone": "UTC"
        },
        "datasets": { "apps": {} },
        "evidenceProviders": {
            "avail-provider": {
                "contracts": "evidence/contracts.json",
                "subjectResolution": "trusted-provider-exact-selector"
            }
        },
        "actionPlans": {
            "refuse-plan": {
                "runtime": "rhai",
                "source": "scripts/refuse.rhai",
                "entrypoint": "plan",
                "abi": "registry.action-plan/v1"
            },
            "verify-plan": {
                "runtime": "rhai",
                "source": "scripts/verify.rhai",
                "entrypoint": "plan",
                "abi": "registry.action-plan/v1",
                "capabilities": ["evidence"]
            }
        },
        "recordTypes": {
            "application": {
                "primaryDataset": "apps",
                "route": "applications",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    {
                        "id": "closure-reason",
                        "apiName": "closureReason",
                        "type": "string",
                        "maximumLength": 80,
                        "classification": "internal",
                        "requiredWhen": { "field": "status", "equals": "closed" },
                        "allowedWhen": { "field": "status", "equals": "closed" }
                    },
                    { "id": "note", "type": "string", "maximumLength": 80, "classification": "internal" }
                ]
            }
        },
        "actions": {
            "close-app": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "app", "type": "reference", "target": "application", "required": true, "classification": "internal" },
                    { "id": "justification", "type": "string", "maximumLength": 80, "required": true, "classification": "internal" },
                    { "id": "next-status", "apiName": "nextStatus", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    {
                        "id": "reason",
                        "type": "string",
                        "maximumLength": 80,
                        "classification": "internal",
                        "requiredWhen": { "field": "next-status", "equals": "closed" },
                        "allowedWhen": { "field": "next-status", "equals": "closed" }
                    }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "patch-app",
                        "target": { "fromInput": "app" },
                        "operation": "patch",
                        "set": {
                            "status": { "fromInput": "next-status" },
                            "closure-reason": { "fromInput": "reason" }
                        }
                    }]
                }
            },
            "refuse-app": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "app", "type": "reference", "target": "application", "required": true, "classification": "internal" },
                    { "id": "amount", "type": "int64", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "scripted",
                    "actionPlan": "refuse-plan",
                    "inputs": ["app", "amount"],
                    "writes": [{
                        "id": "app",
                        "target": { "fromInput": "app" },
                        "operation": "patch",
                        "fields": ["note"]
                    }],
                    "refusals": [{
                        "code": "amount-too-high",
                        "label": "Amount exceeds limit."
                    }]
                }
            },
            "verify-app": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "app", "type": "reference", "target": "application", "required": true, "classification": "internal" }
                ],
                "evidence": [{
                    "id": "check-status",
                    "provider": "avail-provider",
                    "requirement": "urn:example:avail:status-v1",
                    "subjects": { "subject": { "profile": "subject-id-v1" } },
                    "outputs": ["active"],
                    "maximumObservationAgeSeconds": 60
                }],
                "plan": {
                    "type": "scripted",
                    "actionPlan": "verify-plan",
                    "inputs": ["app"],
                    "writes": [{
                        "id": "app",
                        "target": { "fromInput": "app" },
                        "operation": "patch",
                        "fields": ["note"]
                    }],
                    "refusals": [{
                        "code": "inactive",
                        "label": "Subject is inactive."
                    }]
                }
            },
            "break-record-rule": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "app", "type": "reference", "target": "application", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "patch-app",
                        "target": { "fromInput": "app" },
                        "operation": "patch",
                        "set": { "status": { "value": "closed" } },
                        "clear": ["closure-reason"]
                    }]
                }
            },
            "break-allowed-rule": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "app", "type": "reference", "target": "application", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "patch-app",
                        "target": { "fromInput": "app" },
                        "operation": "patch",
                        "set": { "closure-reason": { "value": "not-allowed-while-draft" } }
                    }]
                }
            },
            "transfer-app": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "app", "type": "reference", "target": "application", "required": true, "classification": "internal" },
                    { "id": "new-jurisdiction", "apiName": "newJurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "patch-app",
                        "target": { "fromInput": "app" },
                        "operation": "patch",
                        "set": { "jurisdiction": { "fromInput": "new-jurisdiction" } }
                    }]
                }
            }
        },
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "records:write", "actions:invoke"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [{
                        "recordType": "application",
                        "operations": ["create", "get", "list"],
                        "readableFields": ["jurisdiction", "status", "closure-reason", "note"],
                        "writableFields": ["jurisdiction", "status", "closure-reason", "note"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }],
                    "actions": [
                        {
                            "action": "close-app",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "application", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["patch-app"]
                        },
                        {
                            "action": "refuse-app",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "application", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["app"]
                        },
                        {
                            "action": "verify-app",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "application", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["app"]
                        },
                        {
                            "action": "break-record-rule",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "application", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["patch-app"]
                        },
                        {
                            "action": "break-allowed-rule",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "application", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["patch-app"]
                        },
                        {
                            "action": "transfer-app",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "application", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["patch-app"]
                        }
                    ]
                }
            }
        }
    });

    let database = TestDatabase::create(8).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, project, &assets, "avail-stages-pkg").await;

    let (app_id, _rev) = create_record(
        &app,
        "applications",
        clerk_claims("zone-a"),
        json!({ "jurisdiction": "zone-a", "status": "draft" }),
        "app-create-1",
    )
    .await;

    // 1. Input rules: missing static required: true input -> input-required + missingInputs.
    let missing = post_availability(
        &app,
        "close-app",
        clerk_claims("zone-a"),
        None,
        "app",
        json!({ "app": app_id, "nextStatus": "closed" }),
    )
    .await;
    assert_eq!(missing.status, StatusCode::OK, "{}", missing.body);
    let avail = &missing.body["availability"];
    assert!(avail["available"].is_null(), "{avail}");
    assert_eq!(avail["reason"], json!("input-required"), "{avail}");
    assert_eq!(avail["missingInputs"], json!(["justification"]), "{avail}");

    // 2. Input rules: conditional requiredWhen violation -> input-rule-failed.
    let req_when_fail = post_availability(
        &app,
        "close-app",
        clerk_claims("zone-a"),
        None,
        "app",
        json!({ "app": app_id, "justification": "done", "nextStatus": "closed" }),
    )
    .await;
    assert_eq!(
        req_when_fail.status,
        StatusCode::OK,
        "{}",
        req_when_fail.body
    );
    let avail = &req_when_fail.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("input-rule-failed"), "{avail}");
    assert!(avail["checked"]
        .as_array()
        .expect("checked")
        .contains(&json!("input-rules")));

    // 3. Input rules: conditional allowedWhen violation -> input-rule-failed.
    let allow_when_fail = post_availability(
        &app,
        "close-app",
        clerk_claims("zone-a"),
        None,
        "app",
        json!({ "app": app_id, "justification": "still draft", "nextStatus": "draft", "reason": "premature" }),
    )
    .await;
    assert_eq!(
        allow_when_fail.status,
        StatusCode::OK,
        "{}",
        allow_when_fail.body
    );
    let avail = &allow_when_fail.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("input-rule-failed"), "{avail}");

    // 4. Plan: Rhai refusal -> plan-refused + code + label.
    let refused = post_availability(
        &app,
        "refuse-app",
        clerk_claims("zone-a"),
        None,
        "app",
        json!({ "app": app_id, "amount": 200 }),
    )
    .await;
    assert_eq!(refused.status, StatusCode::OK, "{}", refused.body);
    let avail = &refused.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("plan-refused"), "{avail}");
    assert_eq!(avail["code"], json!("amount-too-high"), "{avail}");
    assert_eq!(avail["label"], json!("Amount exceeds limit."), "{avail}");
    assert!(avail["checked"]
        .as_array()
        .expect("checked")
        .contains(&json!("plan")));

    // 5. Plan: Rhai calling evidence::resolve halts with external-call.
    let external = post_availability(
        &app,
        "verify-app",
        clerk_claims("zone-a"),
        None,
        "app",
        json!({ "app": app_id }),
    )
    .await;
    assert_eq!(external.status, StatusCode::OK, "{}", external.body);
    let avail = &external.body["availability"];
    assert!(avail["available"].is_null(), "{avail}");
    assert_eq!(avail["reason"], json!("external-call"), "{avail}");
    assert_eq!(
        avail["notChecked"]["plan"],
        json!("external-call"),
        "{avail}"
    );
    assert_eq!(
        avail["notChecked"]["evidence"],
        json!("external-call"),
        "{avail}"
    );

    // 6. Record-rules: planned effect violating requiredWhen via jsonb_populate_record.
    let rec_req_fail = post_availability(
        &app,
        "break-record-rule",
        clerk_claims("zone-a"),
        None,
        "app",
        json!({ "app": app_id }),
    )
    .await;
    assert_eq!(rec_req_fail.status, StatusCode::OK, "{}", rec_req_fail.body);
    let avail = &rec_req_fail.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("record-rule-failed"), "{avail}");
    assert!(avail["checked"]
        .as_array()
        .expect("checked")
        .contains(&json!("record-rules")));

    // Record-rules: planned effect violating allowedWhen via jsonb_populate_record.
    let rec_allow_fail = post_availability(
        &app,
        "break-allowed-rule",
        clerk_claims("zone-a"),
        None,
        "app",
        json!({ "app": app_id }),
    )
    .await;
    assert_eq!(
        rec_allow_fail.status,
        StatusCode::OK,
        "{}",
        rec_allow_fail.body
    );
    let avail = &rec_allow_fail.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("record-rule-failed"), "{avail}");

    // 7. Write-boundary: planned effect moves record outside caller's row boundary.
    let outside = post_availability(
        &app,
        "transfer-app",
        clerk_claims("zone-a"),
        None,
        "app",
        json!({ "app": app_id, "newJurisdiction": "zone-b" }),
    )
    .await;
    assert_eq!(outside.status, StatusCode::OK, "{}", outside.body);
    let avail = &outside.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("outside-boundary"), "{avail}");
    assert!(avail["checked"]
        .as_array()
        .expect("checked")
        .contains(&json!("write-boundary")));

    // 8. Happy path through all stages including record-rules and write-boundary.
    let ok = post_availability(
        &app,
        "close-app",
        clerk_claims("zone-a"),
        None,
        "app",
        json!({
            "app": app_id,
            "justification": "completed",
            "nextStatus": "closed",
            "reason": "resolved"
        }),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    let avail = &ok.body["availability"];
    assert_eq!(avail["available"], json!(true), "{avail}");
    let checked = avail["checked"].as_array().expect("checked");
    for stage in [
        "authority",
        "input-rules",
        "plan",
        "record-rules",
        "write-boundary",
    ] {
        assert!(checked.contains(&json!(stage)), "missing {stage}: {avail}");
    }

    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_is_readonly_preserves_identifier_sequences_and_does_not_block_on_row_locks() {
    let project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-readonly-locks",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-locks.example.test",
            "timezone": "UTC"
        },
        "datasets": { "tickets": {} },
        "recordTypes": {
            "ticket": {
                "primaryDataset": "tickets",
                "route": "tickets",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "note", "type": "string", "maximumLength": 80, "classification": "internal" },
                    {
                        "id": "ticket-number",
                        "apiName": "ticketNumber",
                        "type": "string",
                        "minimumLength": 1,
                        "maximumLength": 32,
                        "required": true,
                        "classification": "internal",
                        "generate": { "type": "sequence", "prefix": "TKT-", "minimumDigits": 4 }
                    }
                ]
            }
        },
        "actions": {
            "issue-child": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "ticket", "type": "reference", "target": "ticket", "required": true, "classification": "internal" }
                ],
                "commitGuards": {
                    "targets": [{
                        "input": "ticket",
                        "when": { "field": "status", "equals": "open" },
                        "reason": "ticket-closed",
                        "label": "Ticket is closed."
                    }]
                },
                "plan": {
                    "type": "fixed",
                    "effects": [
                        {
                            "id": "mark-parent",
                            "target": { "fromInput": "ticket" },
                            "operation": "patch",
                            "set": { "status": { "value": "parent" } }
                        },
                        {
                            "id": "create-child",
                            "target": { "recordType": "ticket" },
                            "operation": "create",
                            "set": {
                                "jurisdiction": { "value": "zone-a" },
                                "status": { "value": "open" }
                            }
                        }
                    ]
                }
            }
        },
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "records:write", "actions:invoke"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [{
                        "recordType": "ticket",
                        "operations": ["create", "get", "list"],
                        "readableFields": ["jurisdiction", "status", "note", "ticket-number"],
                        "writableFields": ["jurisdiction", "status", "note"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }],
                    "actions": [{
                        "action": "issue-child",
                        "operations": ["invoke"],
                        "targets": [{ "recordType": "ticket", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                        "results": ["mark-parent", "create-child"]
                    }]
                }
            }
        }
    });

    let database = TestDatabase::create(8).await;
    let (app, _pool, compiled, _identity) =
        build_app(&database, project, &[], "avail-readonly-locks-pkg").await;

    let (ticket_id, _rev) = create_record(
        &app,
        "tickets",
        clerk_claims("zone-a"),
        json!({ "jurisdiction": "zone-a", "status": "open", "note": NOTE_SENTINEL }),
        "ticket-1",
    )
    .await;

    let next_before: String = database
        .admin
        .query_one(
            "SELECT next_value::text FROM registry_internal.registry_generated_identifier_counters \
             WHERE entity_id = 'ticket' AND field_id = 'ticket-number'",
            &[],
        )
        .await
        .expect("counter row exists after ticket create")
        .get(0);
    assert_eq!(next_before, "2");

    // 1. Dry-run leaves sequence counter unchanged and reports notChecked.identifiers == "dry-run".
    let dry = post_availability(
        &app,
        "issue-child",
        clerk_claims("zone-a"),
        None,
        "ticket",
        json!({ "ticket": ticket_id }),
    )
    .await;
    assert_eq!(dry.status, StatusCode::OK, "{}", dry.body);
    let avail = &dry.body["availability"];
    assert_eq!(avail["available"], json!(true), "{avail}");
    assert_eq!(
        avail["notChecked"]["identifiers"],
        json!("dry-run"),
        "{avail}"
    );

    let next_after: String = database
        .admin
        .query_one(
            "SELECT next_value::text FROM registry_internal.registry_generated_identifier_counters \
             WHERE entity_id = 'ticket' AND field_id = 'ticket-number'",
            &[],
        )
        .await
        .expect("counter row still exists")
        .get(0);
    assert_eq!(next_after, next_before, "dry-run must not bump sequence");

    // 2. Concurrent uncommitted UPDATE row lock does NOT block availability (no FOR UPDATE).
    let entity = &compiled.entities()["ticket"];
    let status_col = &entity.fields["status"].physical_name;
    let table = &entity.physical_table;
    let (locker, locker_task) = database.connect_admin().await;
    locker
        .batch_execute("BEGIN")
        .await
        .expect("locker begins tx");
    locker
        .execute(
            &format!(
                "UPDATE registry_data.\"{table}\" SET \"{status_col}\" = 'closed' \
                 WHERE record_id = $1::text::uuid"
            ),
            &[&ticket_id],
        )
        .await
        .expect("locker holds row lock");

    let locked_resp = tokio::time::timeout(
        Duration::from_secs(3),
        post_availability(
            &app,
            "issue-child",
            clerk_claims("zone-a"),
            None,
            "ticket",
            json!({ "ticket": ticket_id }),
        ),
    )
    .await
    .expect("availability must not block on uncommitted UPDATE row lock");
    assert_eq!(locked_resp.status, StatusCode::OK, "{}", locked_resp.body);
    assert_eq!(locked_resp.body["availability"]["available"], json!(true));

    locker
        .batch_execute("ROLLBACK")
        .await
        .expect("locker rolls back");
    locker_task.abort();

    // 3. Audit: paired pre-I/O attempt + terminal entries with availabilityOutcome and no field values.
    database.assert_every_audit_request_answered_once();
    let entries = database.audit_entries();
    let serialized = serde_json::to_string(&entries).expect("audit serializes");
    assert!(
        !serialized.contains(NOTE_SENTINEL),
        "record note value leaked into audit log"
    );
    let attempts = entries
        .iter()
        .filter(|e| {
            e["record"]["operationId"] == "actions.issue-child.availability"
                && e["record"]["phase"] == "attempt"
        })
        .count();
    let terminals = entries
        .iter()
        .filter(|e| {
            e["record"]["operationId"] == "actions.issue-child.availability"
                && e["record"]["phase"] == "terminal"
                && e["record"]["availabilityOutcome"] == "available"
        })
        .count();
    assert_eq!(attempts, 2);
    assert_eq!(terminals, 2);

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inline_availability_get_and_list_contracts_and_validation() {
    let project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-inline",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-inline.example.test",
            "timezone": "UTC"
        },
        "datasets": { "items": {} },
        "recordTypes": {
            "item": {
                "primaryDataset": "items",
                "route": "items",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "string", "maximumLength": 32, "required": false, "classification": "internal" },
                    { "id": "protection-level", "apiName": "protectionLevel", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "note", "type": "string", "maximumLength": 80, "classification": "internal" }
                ],
                "disclosureConditions": {
                    "hide-status": {
                        "when": { "field": "protection-level", "equals": "protected" },
                        "withhold": "fields",
                        "fields": ["status"],
                        "exemptProfiles": ["officer"]
                    }
                }
            },
            "other": {
                "primaryDataset": "items",
                "route": "others",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "label", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" }
                ]
            }
        },
        "actions": {
            "z-close": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "item", "type": "reference", "target": "item", "required": true, "classification": "internal" }
                ],
                "commitGuards": {
                    "targets": [{
                        "input": "item",
                        "when": { "field": "status", "equals": "open" },
                        "reason": "already-closed",
                        "label": "Already closed."
                    }]
                },
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "close",
                        "target": { "fromInput": "item" },
                        "operation": "patch",
                        "set": { "status": { "value": "closed" } }
                    }]
                }
            },
            "m-escalate": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "item", "type": "reference", "target": "item", "required": true, "classification": "internal" },
                    { "id": "expected-note", "apiName": "expectedNote", "type": "string", "maximumLength": 80, "required": true, "classification": "internal" }
                ],
                "commitGuards": {
                    "targets": [{
                        "input": "item",
                        "when": { "field": "note", "equals": { "input": "expected-note" } },
                        "reason": "note-mismatch",
                        "label": "Note does not match."
                    }]
                },
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "escalate",
                        "target": { "fromInput": "item" },
                        "operation": "patch",
                        "set": { "status": { "value": "escalated" } }
                    }]
                }
            },
            "a-review": {
                "execution": {
                    "mode": "proposal",
                    "proposal": {
                        "review": { "type": "none" },
                        "application": { "mode": "manual" },
                        "retention": { "mode": "operator-erase" }
                    }
                },
                "inputs": [
                    { "id": "item", "type": "reference", "target": "item", "required": true, "classification": "internal" },
                    { "id": "comment", "type": "string", "maximumLength": 80, "required": true, "classification": "internal" }
                ],
                "commitGuards": {
                    "targets": [{
                        "input": "item",
                        "when": { "field": "status", "equals": "open" },
                        "reason": "not-open",
                        "label": "Not open."
                    }]
                },
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "review",
                        "target": { "fromInput": "item" },
                        "operation": "patch",
                        "set": { "note": { "fromInput": "comment" } }
                    }]
                }
            },
            "unpermitted-action": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "item", "type": "reference", "target": "item", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "override",
                        "target": { "fromInput": "item" },
                        "operation": "patch",
                        "set": { "status": { "value": "overridden" } }
                    }]
                }
            },
            "other-action": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "other", "type": "reference", "target": "other", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "touch-other",
                        "target": { "fromInput": "other" },
                        "operation": "patch",
                        "set": { "label": { "value": "updated" } }
                    }]
                }
            }
        },
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "records:write", "actions:invoke"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [{
                        "recordType": "item",
                        "operations": ["create", "get", "list"],
                        "readableFields": ["jurisdiction", "status", "protection-level", "note"],
                        "writableFields": ["jurisdiction", "status", "protection-level", "note"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }],
                    "actions": [
                        {
                            "action": "z-close",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["close"]
                        },
                        {
                            "action": "m-escalate",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["escalate"]
                        },
                        {
                            "action": "a-review",
                            "operations": ["start"],
                            "targets": [{ "recordType": "item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }]
                        }
                    ],
                    "proposals": [{
                        "action": "a-review",
                        "operations": ["get", "list", "edit", "submit", "cancel", "apply"],
                        "party": "owner",
                        "readableInputs": ["item", "comment"],
                        "targets": [{ "recordType": "item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }]
                    }]
                }
            },
            "officer": {
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "actions:officer"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [{
                        "recordType": "item",
                        "operations": ["get", "list"],
                        "readableFields": ["jurisdiction", "status", "protection-level", "note"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }],
                    "actions": [
                        {
                            "action": "unpermitted-action",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["override"]
                        },
                        {
                            "action": "other-action",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "other", "rowBoundaries": "unrestricted" }],
                            "results": ["touch-other"]
                        }
                    ]
                }
            }
        }
    });

    let database = TestDatabase::create(8).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, project, &[], "avail-inline-pkg").await;

    let (open_id, _) = create_record(
        &app,
        "items",
        clerk_claims("zone-a"),
        json!({ "jurisdiction": "zone-a", "status": "open", "protectionLevel": "none", "note": "alpha" }),
        "item-open",
    )
    .await;
    let (closed_id, _) = create_record(
        &app,
        "items",
        clerk_claims("zone-a"),
        json!({ "jurisdiction": "zone-a", "status": "closed", "protectionLevel": "none", "note": "beta" }),
        "item-closed",
    )
    .await;
    let (protected_id, _) = create_record(
        &app,
        "items",
        clerk_claims("zone-a"),
        json!({ "jurisdiction": "zone-a", "status": "closed", "protectionLevel": "protected", "note": "gamma" }),
        "item-protected",
    )
    .await;

    // 1. GET /v1/records/items/{id}?include=actions (open item).
    let get_open = read_resp(
        send(
            &app,
            Method::GET,
            &format!("/v1/records/items/{open_id}?include=actions"),
            clerk_claims("zone-a"),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(get_open.status, StatusCode::OK, "{}", get_open.body);
    assert_no_store_no_etag(&get_open);
    let actions = get_open.body["actions"].as_array().expect("actions array");
    let action_ids: Vec<&str> = actions
        .iter()
        .map(|entry| entry["action"].as_str().expect("action id"))
        .collect();
    assert_eq!(action_ids, vec!["a-review", "m-escalate", "z-close"]);

    // Proposal runs guard-only (no plan checked, notChecked.plan == "dry-run").
    assert_eq!(actions[0]["kind"], json!("proposal"));
    let prop_avail = &actions[0]["availability"];
    assert_eq!(prop_avail["available"], json!(true), "{prop_avail}");
    let prop_checked = prop_avail["checked"].as_array().expect("checked");
    assert!(prop_checked.contains(&json!("guards")), "{prop_avail}");
    assert!(!prop_checked.contains(&json!("plan")), "{prop_avail}");
    assert_eq!(
        prop_avail["notChecked"]["plan"],
        json!("dry-run"),
        "{prop_avail}"
    );

    // Immediate action with {input} guard reports input-required.
    assert_eq!(actions[1]["kind"], json!("immediate"));
    assert_eq!(
        actions[1]["availability"]["reason"],
        json!("input-required")
    );
    assert_eq!(
        actions[1]["availability"]["missingInputs"],
        json!(["expectedNote"])
    );

    // Immediate action runs full dry-run (plan checked).
    assert_eq!(actions[2]["kind"], json!("immediate"));
    let imm_avail = &actions[2]["availability"];
    assert_eq!(imm_avail["available"], json!(true), "{imm_avail}");
    assert!(imm_avail["checked"]
        .as_array()
        .expect("checked")
        .contains(&json!("plan")));

    // Invalid include query -> 400 query.invalid.
    let bad_include = read_resp(
        send(
            &app,
            Method::GET,
            &format!("/v1/records/items/{open_id}?include=invalid"),
            clerk_claims("zone-a"),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(bad_include.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_include.body["code"], json!("query.invalid"));

    // 2. GET /v1/records/items?include=actions&actions=z-close,m-escalate,a-review.
    let list_resp = read_resp(
        send(
            &app,
            Method::GET,
            "/v1/records/items?include=actions&actions=z-close,m-escalate,a-review",
            clerk_claims("zone-a"),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(list_resp.status, StatusCode::OK, "{}", list_resp.body);
    assert_no_store_no_etag(&list_resp);
    assert_eq!(list_resp.body["actionsChecked"], json!(["guards"]));

    let items = list_resp.body["items"].as_array().expect("items array");
    assert_eq!(items.len(), 3);
    let find_item = |id: &str| {
        items
            .iter()
            .find(|item| item["recordId"].as_str() == Some(id))
            .expect("item present")
    };
    let action_map = |item: &Value| -> BTreeMap<String, Value> {
        item["actions"]
            .as_array()
            .expect("item actions array")
            .iter()
            .map(|entry| {
                (
                    entry["action"].as_str().expect("action id").to_owned(),
                    entry["availability"].clone(),
                )
            })
            .collect()
    };

    let open_actions = action_map(find_item(&open_id));
    assert_eq!(open_actions["z-close"]["available"], json!(true));
    assert!(open_actions["m-escalate"]["available"].is_null());
    assert_eq!(
        open_actions["m-escalate"]["reason"],
        json!("input-required")
    );
    assert_eq!(open_actions["a-review"]["available"], json!(true));

    let closed_actions = action_map(find_item(&closed_id));
    assert_eq!(closed_actions["z-close"]["available"], json!(false));
    assert_eq!(
        closed_actions["z-close"]["reason"],
        json!("guard-not-satisfied")
    );
    assert_eq!(closed_actions["z-close"]["code"], json!("already-closed"));
    assert_eq!(closed_actions["z-close"]["label"], json!("Already closed."));
    assert_eq!(closed_actions["a-review"]["code"], json!("not-open"));

    let protected_actions = action_map(find_item(&protected_id));
    assert!(protected_actions["z-close"]["available"].is_null());
    assert_eq!(
        protected_actions["z-close"]["reason"],
        json!("not-disclosed")
    );
    assert!(protected_actions["z-close"].get("code").is_none());
    assert!(protected_actions["z-close"].get("label").is_none());
    assert!(protected_actions["a-review"]["available"].is_null());
    assert_eq!(
        protected_actions["a-review"]["reason"],
        json!("not-disclosed")
    );

    // 3. Invalid `actions` query variants -> 400 query.invalid.
    for query in [
        "include=actions",
        "actions=z-close",
        "include=actions&actions=",
        "include=actions&actions=z-close,z-close",
        "include=actions&actions=a1,a2,a3,a4,a5,a6,a7,a8,a9",
        "include=actions&actions=unpermitted-action",
        "include=actions&actions=other-action",
    ] {
        let resp = read_resp(
            send(
                &app,
                Method::GET,
                &format!("/v1/records/items?{query}"),
                clerk_claims("zone-a"),
                &[],
                Vec::new(),
            )
            .await,
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "query {query} -> {}",
            resp.body
        );
        assert_eq!(
            resp.body["code"],
            json!("query.invalid"),
            "query {query} -> {}",
            resp.body
        );
    }

    // 4. Read audit records `includedActions`.
    let has_included_actions = database.audit_records().iter().any(|rec| {
        rec["operationId"] == "records.item.list"
            && rec["includedActions"] == json!(["z-close", "m-escalate", "a-review"])
    });
    assert!(
        has_included_actions,
        "expected read audit with includedActions: {:?}",
        database.audit_records()
    );

    database.cleanup().await;
}

/// Two Proposal Actions, so `GET` and `List` both answer from guards alone.
/// `compare-items` guards two references to one Record type, and
/// `attach-item` guards only the Record that is not an item.
fn guards_on_two_references_project() -> Value {
    let zone = json!([{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]);
    let proposal = json!({
        "mode": "proposal",
        "proposal": {
            "review": { "type": "none" },
            "application": { "mode": "manual" },
            "retention": { "mode": "operator-erase" }
        }
    });
    let compared = json!([{ "recordType": "item", "rowBoundaries": zone }]);
    let attached = json!([
        { "recordType": "item", "rowBoundaries": zone },
        { "recordType": "folder", "rowBoundaries": "unrestricted" }
    ]);
    let party = ["get", "list", "edit", "submit", "cancel", "apply"];
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-two-references",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-two-references.example.test"
        },
        "datasets": { "items": {} },
        "recordTypes": {
            "item": {
                "primaryDataset": "items",
                "route": "items",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "note", "type": "string", "maximumLength": 80, "classification": "internal" }
                ]
            },
            "folder": {
                "primaryDataset": "items",
                "route": "folders",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "label", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" }
                ]
            }
        },
        "actions": {
            "compare-items": {
                "execution": proposal,
                "inputs": [
                    { "id": "first", "type": "reference", "target": "item", "required": true, "classification": "internal" },
                    { "id": "second", "type": "reference", "target": "item", "required": true, "classification": "internal" }
                ],
                "commitGuards": {
                    "targets": [
                        { "input": "first", "when": { "field": "status", "equals": "open" }, "reason": "first-not-open", "label": "The first item is not open." },
                        { "input": "second", "when": { "field": "status", "equals": "closed" }, "reason": "second-not-closed", "label": "The second item is not closed." }
                    ]
                },
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "compare",
                        "target": { "fromInput": "first" },
                        "operation": "patch",
                        "set": { "note": { "value": "compared" } }
                    }]
                }
            },
            "attach-item": {
                "execution": proposal,
                "inputs": [
                    { "id": "item", "type": "reference", "target": "item", "required": true, "classification": "internal" },
                    { "id": "folder", "type": "reference", "target": "folder", "required": true, "classification": "internal" }
                ],
                "commitGuards": {
                    "targets": [{ "input": "folder", "when": { "field": "label", "equals": "active" } }]
                },
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "attach",
                        "target": { "fromInput": "item" },
                        "operation": "patch",
                        "set": { "note": { "value": "attached" } }
                    }]
                }
            }
        },
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "records:write", "actions:invoke"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [{
                        "recordType": "item",
                        "operations": ["create", "get", "list"],
                        "readableFields": ["jurisdiction", "status", "note"],
                        "writableFields": ["jurisdiction", "status", "note"],
                        "rowBoundaries": zone
                    }],
                    "actions": [
                        { "action": "compare-items", "operations": ["start"], "targets": compared },
                        { "action": "attach-item", "operations": ["start"], "targets": attached }
                    ],
                    "proposals": [
                        { "action": "compare-items", "operations": party, "party": "owner", "readableInputs": ["first", "second"], "targets": compared },
                        { "action": "attach-item", "operations": party, "party": "owner", "readableInputs": ["item", "folder"], "targets": attached }
                    ]
                }
            }
        }
    })
}

/// `GET` and `List` judge the same guards, so a row never says no where the
/// Record says otherwise, and neither says yes for a guard it did not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inline_get_and_list_judge_the_same_guards_when_an_action_guards_two_references() {
    let database = TestDatabase::create(8).await;
    let (app, _pool, _compiled, _identity) = build_app(
        &database,
        guards_on_two_references_project(),
        &[],
        "avail-two-references-pkg",
    )
    .await;
    let mut ids = BTreeMap::new();
    for status in ["open", "closed"] {
        let (id, _) = create_record(
            &app,
            "items",
            clerk_claims("zone-a"),
            json!({ "jurisdiction": "zone-a", "status": status }),
            status,
        )
        .await;
        ids.insert(status, id);
    }

    let list = read_resp(
        send(
            &app,
            Method::GET,
            "/v1/records/items?include=actions&actions=attach-item,compare-items",
            clerk_claims("zone-a"),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    assert_eq!(list.body["actionsChecked"], json!(["guards"]));

    let unread_guards = json!({
        "available": null,
        "reason": "dry-run",
        "observedRevision": 1,
        "checked": ["authority"],
        "notChecked": { "guards": "dry-run", "plan": "dry-run", "write-boundary": "dry-run" }
    });
    for (status, get_compared, list_compared) in [
        (
            "open",
            unread_guards.clone(),
            json!({ "available": null, "reason": "dry-run" }),
        ),
        (
            "closed",
            json!({
                "available": false,
                "reason": "guard-not-satisfied",
                "code": "first-not-open",
                "label": "The first item is not open.",
                "observedRevision": 1,
                "checked": ["authority", "guards"],
                "notChecked": { "plan": "dry-run", "write-boundary": "dry-run" }
            }),
            json!({
                "available": false,
                "reason": "guard-not-satisfied",
                "code": "first-not-open",
                "label": "The first item is not open."
            }),
        ),
    ] {
        let id = &ids[status];
        let get = read_resp(
            send(
                &app,
                Method::GET,
                &format!("/v1/records/items/{id}?include=actions"),
                clerk_claims("zone-a"),
                &[],
                Vec::new(),
            )
            .await,
        )
        .await;
        assert_eq!(get.status, StatusCode::OK, "{}", get.body);
        assert_eq!(
            get.body["actions"],
            json!([
                { "action": "attach-item", "kind": "proposal", "availability": unread_guards },
                { "action": "compare-items", "kind": "proposal", "availability": get_compared }
            ]),
            "GET of the {status} item"
        );
        let row = list.body["items"]
            .as_array()
            .expect("items array")
            .iter()
            .find(|item| item["recordId"] == json!(id))
            .expect("item listed");
        assert_eq!(
            row["actions"],
            json!([
                { "action": "attach-item", "kind": "proposal", "availability": { "available": null, "reason": "dry-run" } },
                { "action": "compare-items", "kind": "proposal", "availability": list_compared }
            ]),
            "List row of the {status} item"
        );
    }
    database.cleanup().await;
}

/// The cursor carries the Actions of the first page, so a caller who pages
/// with the cursor alone gets the same answers on every page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_page_of_a_list_reports_the_actions_its_first_page_asked_for() {
    let database = TestDatabase::create(8).await;
    let (app, _pool, _compiled, _identity) = build_app(
        &database,
        guards_on_two_references_project(),
        &[],
        "avail-paged-actions-pkg",
    )
    .await;
    let mut expected = BTreeMap::new();
    for (status, compared) in [
        ("open", json!({ "available": null, "reason": "dry-run" })),
        (
            "closed",
            json!({
                "available": false,
                "reason": "guard-not-satisfied",
                "code": "first-not-open",
                "label": "The first item is not open."
            }),
        ),
    ] {
        let (id, _) = create_record(
            &app,
            "items",
            clerk_claims("zone-a"),
            json!({ "jurisdiction": "zone-a", "status": status }),
            status,
        )
        .await;
        expected.insert(
            id,
            json!([
                { "action": "compare-items", "kind": "proposal", "availability": compared },
                { "action": "attach-item", "kind": "proposal", "availability": { "available": null, "reason": "dry-run" } }
            ]),
        );
    }

    let page = async |query: String| {
        let page = read_resp(
            send(
                &app,
                Method::GET,
                &format!("/v1/records/items?{query}"),
                clerk_claims("zone-a"),
                &[],
                Vec::new(),
            )
            .await,
        )
        .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        page.body
    };
    let first = page("include=actions&actions=compare-items,attach-item&limit=1".to_owned()).await;
    let cursor = first["pageInfo"]["nextCursor"]
        .as_str()
        .expect("the first page continues");
    let second = page(format!("cursor={cursor}")).await;
    assert_eq!(second["pageInfo"]["nextCursor"], Value::Null);
    let mut answered = BTreeMap::new();
    for body in [&first, &second] {
        assert_eq!(body["actionsChecked"], json!(["guards"]), "{body}");
        let items = body["items"].as_array().expect("items array");
        assert_eq!(items.len(), 1, "{body}");
        answered.insert(
            items[0]["recordId"].as_str().expect("recordId").to_owned(),
            items[0]["actions"].clone(),
        );
    }
    assert_eq!(answered, expected);
    let included = database
        .audit_records()
        .iter()
        .filter(|record| {
            record["operationId"] == "records.item.list"
                && record["includedActions"] == json!(["compare-items", "attach-item"])
        })
        .count();
    assert_eq!(included, 2, "each page is journalled with its Actions");

    // A List that asked for no Action keeps answering none.
    let plain = page("limit=1".to_owned()).await;
    let cursor = plain["pageInfo"]["nextCursor"]
        .as_str()
        .expect("the plain page continues");
    let continued = page(format!("cursor={cursor}")).await;
    assert_eq!(continued.get("actionsChecked"), None, "{continued}");
    assert_eq!(continued["items"][0].get("actions"), None, "{continued}");
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inline_availability_get_refuses_more_than_32_matching_actions() {
    let mut actions = Map::new();
    let mut action_grants = Vec::new();
    for i in 0..33 {
        let id = format!("act-{i:02}");
        actions.insert(
            id.clone(),
            json!({
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "item", "type": "reference", "target": "item", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "patch",
                        "target": { "fromInput": "item" },
                        "operation": "patch",
                        "set": { "note": { "value": format!("n-{i}") } }
                    }]
                }
            }),
        );
        action_grants.push(json!({
            "action": id,
            "operations": ["invoke"],
            "targets": [{ "recordType": "item", "rowBoundaries": "unrestricted" }],
            "results": ["patch"]
        }));
    }

    let project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-too-many",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-many.example.test",
            "timezone": "UTC"
        },
        "datasets": { "items": {} },
        "recordTypes": {
            "item": {
                "primaryDataset": "items",
                "route": "items",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "note", "type": "string", "maximumLength": 32, "classification": "internal" }
                ]
            }
        },
        "actions": Value::Object(actions),
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "records:write", "actions:invoke"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [{
                        "recordType": "item",
                        "operations": ["create", "get", "list"],
                        "readableFields": ["note"],
                        "writableFields": ["note"],
                        "rowBoundaries": "unrestricted"
                    }],
                    "actions": action_grants
                }
            }
        }
    });

    let database = TestDatabase::create(4).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, project, &[], "avail-too-many-pkg").await;
    let (item_id, _) = create_record(
        &app,
        "items",
        clerk_claims("zone-a"),
        json!({ "note": "init" }),
        "item-many-1",
    )
    .await;

    let resp = read_resp(
        send(
            &app,
            Method::GET,
            &format!("/v1/records/items/{item_id}?include=actions"),
            clerk_claims("zone-a"),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{}", resp.body);
    assert_eq!(resp.body["code"], json!("query.invalid"), "{}", resp.body);

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_record_rules_do_not_leak_unreadable_or_withheld_fields() {
    let project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-rr-disclosure",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-rr.example.test",
            "timezone": "UTC"
        },
        "datasets": { "secrets": {}, "withhelds": {} },
        "recordTypes": {
            "secret-item": {
                "primaryDataset": "secrets",
                "route": "secret-items",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "hidden-flag", "apiName": "hiddenFlag", "type": "string", "maximumLength": 16, "required": true, "classification": "restricted" },
                    {
                        "id": "detail",
                        "type": "string",
                        "maximumLength": 64,
                        "classification": "internal",
                        "allowedWhen": { "field": "hidden-flag", "equals": "yes" }
                    }
                ]
            },
            "withheld-item": {
                "primaryDataset": "withhelds",
                "route": "withheld-items",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "protection-level", "apiName": "protectionLevel", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "string", "maximumLength": 32, "required": false, "classification": "internal" },
                    {
                        "id": "closure-reason",
                        "apiName": "closureReason",
                        "type": "string",
                        "maximumLength": 64,
                        "classification": "internal",
                        "requiredWhen": { "field": "status", "equals": "closed" }
                    }
                ],
                "disclosureConditions": {
                    "hide-status": {
                        "when": { "field": "protection-level", "equals": "protected" },
                        "withhold": "fields",
                        "fields": ["status"],
                        "exemptProfiles": ["officer"]
                    }
                }
            }
        },
        "actions": {
            "update-detail": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "item", "type": "reference", "target": "secret-item", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "set-detail",
                        "target": { "fromInput": "item" },
                        "operation": "patch",
                        "set": { "detail": { "value": "probe" } }
                    }]
                }
            },
            "close-withheld": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "item", "type": "reference", "target": "withheld-item", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "close",
                        "target": { "fromInput": "item" },
                        "operation": "patch",
                        "set": { "status": { "value": "closed" } },
                        "clear": ["closure-reason"]
                    }]
                }
            }
        },
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "records:write", "actions:invoke"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [
                        {
                            "recordType": "secret-item",
                            "operations": ["get", "list"],
                            "readableFields": ["jurisdiction", "detail"],
                            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                        },
                        {
                            "recordType": "withheld-item",
                            "operations": ["get", "list"],
                            "readableFields": ["jurisdiction", "protection-level", "status", "closure-reason"],
                            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                        }
                    ],
                    "actions": [
                        {
                            "action": "update-detail",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "secret-item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["set-detail"]
                        },
                        {
                            "action": "close-withheld",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "withheld-item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["close"]
                        }
                    ]
                }
            },
            "officer": {
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "actions:officer"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [
                        {
                            "recordType": "secret-item",
                            "operations": ["create", "get", "list"],
                            "readableFields": ["jurisdiction", "hidden-flag", "detail"],
                            "writableFields": ["jurisdiction", "hidden-flag", "detail"],
                            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                        },
                        {
                            "recordType": "withheld-item",
                            "operations": ["create", "get", "list"],
                            "readableFields": ["jurisdiction", "protection-level", "status", "closure-reason"],
                            "writableFields": ["jurisdiction", "protection-level", "status", "closure-reason"],
                            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                        }
                    ],
                    "actions": [
                        {
                            "action": "update-detail",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "secret-item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["set-detail"]
                        },
                        {
                            "action": "close-withheld",
                            "operations": ["invoke"],
                            "targets": [{ "recordType": "withheld-item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                            "results": ["close"]
                        }
                    ]
                }
            }
        }
    });

    let database = TestDatabase::create(8).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, project, &[], "avail-rr-disclosure-pkg").await;

    let (secret_id, secret_rev) = create_record(
        &app,
        "secret-items",
        claims(
            "zone-a",
            &["records:read", "records:write", "actions:officer"],
            Some(PURPOSE),
        ),
        json!({ "jurisdiction": "zone-a", "hiddenFlag": "no" }),
        "secret-1",
    )
    .await;
    let (withheld_id, withheld_rev) = create_record(
        &app,
        "withheld-items",
        officer_claims("zone-a"),
        json!({ "jurisdiction": "zone-a", "protectionLevel": "protected", "status": "open" }),
        "withheld-1",
    )
    .await;

    // Unreadable RecordRules controlling field -> not-disclosed for clerk.
    let clerk_secret = post_availability(
        &app,
        "update-detail",
        clerk_claims("zone-a"),
        None,
        "item",
        json!({ "item": secret_id }),
    )
    .await;
    assert_eq!(clerk_secret.status, StatusCode::OK, "{}", clerk_secret.body);
    let avail = &clerk_secret.body["availability"];
    assert_no_forbidden_guard_keys(avail);
    assert!(avail["available"].is_null(), "{avail}");
    assert_eq!(avail["reason"], json!("not-disclosed"), "{avail}");
    assert_eq!(avail["observedRevision"], json!(secret_rev), "{avail}");
    assert_eq!(
        avail["notChecked"]["record-rules"],
        json!("not-disclosed"),
        "{avail}"
    );
    assert!(avail.get("code").is_none(), "{avail}");
    assert!(avail.get("label").is_none(), "{avail}");

    // Officer who can read hiddenFlag evaluates RecordRules and observes record-rule-failed.
    let officer_secret = post_availability(
        &app,
        "update-detail",
        officer_claims("zone-a"),
        Some("officer"),
        "item",
        json!({ "item": secret_id }),
    )
    .await;
    assert_eq!(
        officer_secret.status,
        StatusCode::OK,
        "{}",
        officer_secret.body
    );
    let avail = &officer_secret.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("record-rule-failed"), "{avail}");

    // Dynamically withheld RecordRules controlling field -> not-disclosed for clerk.
    let clerk_withheld = post_availability(
        &app,
        "close-withheld",
        clerk_claims("zone-a"),
        None,
        "item",
        json!({ "item": withheld_id }),
    )
    .await;
    assert_eq!(
        clerk_withheld.status,
        StatusCode::OK,
        "{}",
        clerk_withheld.body
    );
    let avail = &clerk_withheld.body["availability"];
    assert_no_forbidden_guard_keys(avail);
    assert!(avail["available"].is_null(), "{avail}");
    assert_eq!(avail["reason"], json!("not-disclosed"), "{avail}");
    assert_eq!(avail["observedRevision"], json!(withheld_rev), "{avail}");
    assert_eq!(
        avail["notChecked"]["record-rules"],
        json!("not-disclosed"),
        "{avail}"
    );
    assert!(avail.get("code").is_none(), "{avail}");
    assert!(avail.get("label").is_none(), "{avail}");

    // Exempt officer evaluates RecordRules and observes record-rule-failed.
    let officer_withheld = post_availability(
        &app,
        "close-withheld",
        officer_claims("zone-a"),
        Some("officer"),
        "item",
        json!({ "item": withheld_id }),
    )
    .await;
    assert_eq!(
        officer_withheld.status,
        StatusCode::OK,
        "{}",
        officer_withheld.body
    );
    let avail = &officer_withheld.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("record-rule-failed"), "{avail}");

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_list_inline_actions_enforces_per_action_claim_authorization() {
    let project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-list-auth",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-list-auth.example.test",
            "timezone": "UTC"
        },
        "datasets": { "items": {} },
        "recordTypes": {
            "item": {
                "primaryDataset": "items",
                "route": "items",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" }
                ]
            }
        },
        "actions": {
            "close-item": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "item", "type": "reference", "target": "item", "required": true, "classification": "internal" }
                ],
                "commitGuards": {
                    "targets": [{
                        "input": "item",
                        "when": { "field": "status", "equals": "open" },
                        "reason": "already-closed",
                        "label": "Already closed."
                    }]
                },
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "close",
                        "target": { "fromInput": "item" },
                        "operation": "patch",
                        "set": { "status": { "value": "closed" } }
                    }]
                }
            }
        },
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "records:write", "actions:invoke"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [{
                        "recordType": "item",
                        "operations": ["create", "get", "list"],
                        "readableFields": ["jurisdiction", "status"],
                        "writableFields": ["jurisdiction", "status"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }],
                    "actions": [{
                        "action": "close-item",
                        "operations": ["invoke"],
                        "targets": [{ "recordType": "item", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }],
                        "results": ["close"]
                    }]
                }
            }
        }
    });

    let database = TestDatabase::create(4).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, project, &[], "avail-list-auth-pkg").await;
    create_record(
        &app,
        "items",
        clerk_claims("zone-a"),
        json!({ "jurisdiction": "zone-a", "status": "open" }),
        "item-auth-1",
    )
    .await;

    // Agent caller without a task grant holds the profile scopes for list, but
    // fails per-Action authorization on `close-item` -> 400 query.invalid.
    let mut direct_claims = BTreeMap::new();
    direct_claims.insert(
        "jurisdiction".to_owned(),
        VerifiedClaimValue::direct_string("zone-a").expect("direct claim"),
    );
    let agent_without_grant = VerifiedRequestClaims::authenticated_with_actor_kind(
        "registry_principal",
        PRINCIPAL,
        ["records:read", "records:write", "actions:invoke"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        Some(PURPOSE.to_owned()),
        direct_claims,
        registry_platform_oidc::ActorKind::Agent,
    )
    .expect("agent claims");
    let denied = read_resp(
        send(
            &app,
            Method::GET,
            "/v1/records/items?include=actions&actions=close-item",
            agent_without_grant,
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(denied.status, StatusCode::BAD_REQUEST, "{}", denied.body);
    assert_eq!(
        denied.body["code"],
        json!("query.invalid"),
        "{}",
        denied.body
    );

    // Ordinary human clerk caller succeeds.
    let allowed = read_resp(
        send(
            &app,
            Method::GET,
            "/v1/records/items?include=actions&actions=close-item",
            clerk_claims("zone-a"),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_marks_secondary_existing_targets_dry_run_and_checks_create_write_boundary() {
    let mut project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-checked-accuracy",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-checked.example.test",
            "timezone": "UTC"
        },
        "datasets": { "parents": {}, "children": {} },
        "recordTypes": {
            "parent": {
                "primaryDataset": "parents",
                "route": "parents",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "note", "type": "string", "maximumLength": 64, "classification": "internal" }
                ]
            },
            "child": {
                "primaryDataset": "children",
                "route": "children",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    {
                        "id": "closure-reason",
                        "apiName": "closureReason",
                        "type": "string",
                        "maximumLength": 64,
                        "classification": "internal",
                        "requiredWhen": { "field": "status", "equals": "closed" }
                    }
                ]
            }
        },
        "actions": {
            "touch-both": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "parent", "type": "reference", "target": "parent", "required": true, "classification": "internal" },
                    { "id": "child", "type": "reference", "target": "child", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [
                        {
                            "id": "note-parent",
                            "target": { "fromInput": "parent" },
                            "operation": "patch",
                            "set": { "note": { "value": "updated" } }
                        },
                        {
                            "id": "close-child",
                            "target": { "fromInput": "child" },
                            "operation": "patch",
                            "set": { "status": { "value": "closed" } },
                            "clear": ["closure-reason"]
                        }
                    ]
                }
            },
            "spawn-outside": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "parent", "type": "reference", "target": "parent", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "create-child",
                        "target": { "recordType": "child" },
                        "operation": "create",
                        "set": {
                            "jurisdiction": { "value": "zone-b" },
                            "status": { "value": "open" },
                            "closure-reason": { "value": "na" }
                        }
                    }]
                }
            }
        },
        "accessProfiles": {
            "clerk": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read", "records:write", "actions:invoke"],
                "requiredPurposes": [PURPOSE],
                "permissions": {
                    "records": [
                        {
                            "recordType": "parent",
                            "operations": ["create", "get", "list"],
                            "readableFields": ["jurisdiction", "note"],
                            "writableFields": ["jurisdiction", "note"],
                            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                        },
                        {
                            "recordType": "child",
                            "operations": ["create", "get", "list"],
                            "readableFields": ["jurisdiction", "status", "closure-reason"],
                            "writableFields": ["jurisdiction", "status", "closure-reason"],
                            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                        }
                    ],
                    "actions": [
                        {
                            "action": "touch-both",
                            "operations": ["invoke"],
                            "targets": [
                                { "recordType": "parent", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] },
                                { "recordType": "child", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }
                            ],
                            "results": ["note-parent", "close-child"]
                        },
                        {
                            "action": "spawn-outside",
                            "operations": ["invoke"],
                            "targets": [
                                { "recordType": "parent", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] },
                                { "recordType": "child", "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }] }
                            ],
                            "results": ["create-child"]
                        }
                    ]
                }
            }
        }
    });

    // The same grants, without the field that bounds the named target.
    let mut unreadable = project["accessProfiles"]["clerk"].clone();
    unreadable["default"] = json!(false);
    unreadable["permissions"]["records"][0]["readableFields"] = json!(["note"]);
    project["accessProfiles"]["unreadable-clerk"] = unreadable;

    let database = TestDatabase::create(4).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, project, &[], "avail-checked-accuracy-pkg").await;
    let (parent_id, _) = create_record(
        &app,
        "parents",
        clerk_claims("zone-a"),
        json!({ "jurisdiction": "zone-a", "note": "init" }),
        "parent-1",
    )
    .await;
    let (child_id, _) = create_record(
        &app,
        "children",
        clerk_claims("zone-a"),
        json!({ "jurisdiction": "zone-a", "status": "open" }),
        "child-1",
    )
    .await;

    // Secondary existing target with record-rules and write-boundary must be
    // reported as notChecked: dry-run rather than checked.
    let secondary = post_availability(
        &app,
        "touch-both",
        clerk_claims("zone-a"),
        None,
        "parent",
        json!({ "parent": parent_id, "child": child_id }),
    )
    .await;
    assert_eq!(secondary.status, StatusCode::OK, "{}", secondary.body);
    let avail = &secondary.body["availability"];
    assert_eq!(avail["available"], Value::Null, "{avail}");
    assert_eq!(avail["reason"], json!("dry-run"), "{avail}");
    assert_eq!(
        avail["notChecked"]["record-rules"],
        json!("dry-run"),
        "{avail}"
    );
    assert_eq!(
        avail["notChecked"]["write-boundary"],
        json!("dry-run"),
        "{avail}"
    );
    let checked = avail["checked"].as_array().expect("checked");
    assert!(!checked.contains(&json!("record-rules")), "{avail}");
    assert!(!checked.contains(&json!("write-boundary")), "{avail}");

    // One boundary the caller may not read and one that only the write can
    // test: the answer is `not-disclosed`, whatever else is unknown.
    let both = post_availability(
        &app,
        "touch-both",
        clerk_claims("zone-a"),
        Some("unreadable-clerk"),
        "parent",
        json!({ "parent": parent_id, "child": child_id }),
    )
    .await;
    assert_eq!(both.status, StatusCode::OK, "{}", both.body);
    let avail = &both.body["availability"];
    assert_eq!(avail["available"], Value::Null, "{avail}");
    assert_eq!(avail["reason"], json!("not-disclosed"), "{avail}");
    assert_eq!(
        avail["notChecked"]["write-boundary"],
        json!("not-disclosed"),
        "{avail}"
    );

    // Create effect outside the caller's row boundary -> outside-boundary.
    let create_wb = post_availability(
        &app,
        "spawn-outside",
        clerk_claims("zone-a"),
        None,
        "parent",
        json!({ "parent": parent_id }),
    )
    .await;
    assert_eq!(create_wb.status, StatusCode::OK, "{}", create_wb.body);
    let avail = &create_wb.body["availability"];
    assert_eq!(avail["available"], json!(false), "{avail}");
    assert_eq!(avail["reason"], json!("outside-boundary"), "{avail}");
    assert!(
        avail["checked"]
            .as_array()
            .expect("checked")
            .contains(&json!("write-boundary")),
        "{avail}"
    );

    database.cleanup().await;
}

/// Cases belong to a unit, and the clerk reaches a case only through an active
/// membership of its unit.
fn unit_cases_project() -> Value {
    let reference = |id: &str, target: &str| json!({ "id": id, "type": "reference", "target": target, "required": true, "classification": "internal" });
    let text = |id: &str| json!({ "id": id, "type": "string", "maximumLength": 80, "classification": "internal" });
    let case = reference("case", "case");
    let unit = reference("unit", "unit");
    let action = |inputs: Value, effects: Value| {
        json!({
            "execution": { "mode": "immediate" },
            "inputs": inputs,
            "plan": { "type": "fixed", "effects": effects }
        })
    };
    let on_case = |id: &str, input: &str, set: Value| json!({ "id": id, "target": { "fromInput": input }, "operation": "patch", "set": set });
    let create_case = |set: Value| json!({ "id": "open", "target": { "recordType": "case" }, "operation": "create", "set": set });
    let to_unit = json!({ "unit": { "fromInput": "unit" } });
    let note = json!({ "note": { "value": "touched" } });
    let mut propose = action(
        json!([case, unit]),
        json!([on_case("move", "case", to_unit.clone())]),
    );
    propose["execution"] = json!({
        "mode": "proposal",
        "proposal": {
            "review": { "type": "none" },
            "application": { "mode": "manual" },
            "retention": { "mode": "operator-erase" }
        }
    });
    let in_unit = json!([{ "field": "unit", "membership": "membership" }]);
    let grant = |action: &str, results: Value, with_unit: bool| {
        let mut targets = vec![json!({ "recordType": "case", "rowBoundaries": in_unit })];
        if with_unit {
            targets.push(json!({ "recordType": "unit", "rowBoundaries": "unrestricted" }));
        }
        json!({ "action": action, "operations": ["invoke"], "targets": targets, "results": results })
    };
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-membership",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-membership.example.test",
            "timezone": "UTC"
        },
        "datasets": { "cases": {} },
        "recordTypes": {
            "unit": {
                "primaryDataset": "cases", "route": "units", "mutationMode": "mutable", "classification": "internal",
                "fields": [text("name")]
            },
            "membership": {
                "membership": { "key": "unit", "principal": "principal", "active": "active", "profiles": ["clerk"] },
                "primaryDataset": "cases", "route": "memberships", "mutationMode": "mutable", "classification": "internal",
                "fields": [
                    unit,
                    { "id": "principal", "type": "string", "maximumLength": 80, "required": true, "classification": "internal" },
                    { "id": "active", "type": "boolean", "required": true, "classification": "internal" }
                ],
                "indexes": [{ "id": "membership-lookup", "fields": ["principal", "unit", "active"] }]
            },
            "case": {
                "primaryDataset": "cases", "route": "cases", "mutationMode": "mutable", "classification": "internal",
                "fields": [unit, text("note")]
            }
        },
        "actions": {
            "move-case": action(json!([case, unit]), json!([on_case("move", "case", to_unit.clone())])),
            "move-and-note": action(json!([case, unit]), json!([
                on_case("move", "case", to_unit.clone()),
                on_case("note", "case", note.clone())
            ])),
            "open-case": action(json!([case, unit]), json!([create_case(to_unit)])),
            "open-in-new-unit": action(json!([case]), json!([
                { "id": "unit", "target": { "recordType": "unit" }, "operation": "create", "set": { "name": { "value": "new" } } },
                create_case(json!({ "unit": { "fromEffect": "unit" } }))
            ])),
            "note-both": action(json!([case, reference("other", "case")]), json!([
                on_case("first", "case", note.clone()),
                on_case("second", "other", note)
            ])),
            "propose-move": propose
        },
        "accessProfiles": {
            "admin": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:write"],
                "permissions": { "records": [
                    { "recordType": "unit", "operations": ["create", "get"], "readableFields": ["name"], "writableFields": ["name"], "rowBoundaries": "unrestricted" },
                    { "recordType": "membership", "operations": ["create"], "readableFields": ["unit", "principal", "active"], "writableFields": ["unit", "principal", "active"], "rowBoundaries": "unrestricted" },
                    { "recordType": "case", "operations": ["create"], "readableFields": ["unit", "note"], "writableFields": ["unit", "note"], "rowBoundaries": "unrestricted" }
                ] }
            },
            "clerk": {
                "principalClaim": "registry_principal",
                "requiredScopes": ["actions:invoke"],
                "permissions": {
                    "records": [{ "recordType": "case", "operations": ["get", "list"], "readableFields": ["unit", "note"], "rowBoundaries": in_unit }],
                    "actions": [
                        grant("move-case", json!(["move"]), true),
                        grant("move-and-note", json!(["move", "note"]), true),
                        grant("open-case", json!(["open"]), true),
                        grant("open-in-new-unit", json!(["unit", "open"]), true),
                        grant("note-both", json!(["first", "second"]), false),
                        { "action": "propose-move", "operations": ["start"], "targets": [
                            { "recordType": "case", "rowBoundaries": in_unit },
                            { "recordType": "unit", "rowBoundaries": "unrestricted" }
                        ] }
                    ],
                    "proposals": [{
                        "action": "propose-move",
                        "operations": ["get", "list", "edit", "submit", "cancel", "apply"],
                        "party": "owner",
                        "readableInputs": ["case", "unit"],
                        "targets": [
                            { "recordType": "case", "rowBoundaries": in_unit },
                            { "recordType": "unit", "rowBoundaries": "unrestricted" }
                        ]
                    }]
                }
            }
        }
    })
}

/// The dry run cannot take the row locks of the write, so it cannot run the
/// same function. This holds its answers to what the write then does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_answers_a_membership_boundary_as_the_write_does() {
    let database = TestDatabase::create(8).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, unit_cases_project(), &[], "avail-membership-pkg").await;
    let caller = clerk_claims("zone-a");
    let mut units = Vec::new();
    for name in ["first", "second", "foreign"] {
        let (unit, _) = create_record(
            &app,
            "units",
            caller.clone(),
            json!({ "name": name }),
            &format!("unit-{name}"),
        )
        .await;
        if name != "foreign" {
            create_record(
                &app,
                "memberships",
                caller.clone(),
                json!({ "unit": unit, "principal": PRINCIPAL, "active": true }),
                &format!("membership-{name}"),
            )
            .await;
        }
        units.push(unit);
    }
    let mut cases = Vec::new();
    for (index, unit) in [&units[0], &units[0], &units[2]].into_iter().enumerate() {
        let (case, _) = create_record(
            &app,
            "cases",
            caller.clone(),
            json!({ "unit": unit, "note": "new" }),
            &format!("case-{index}"),
        )
        .await;
        cases.push(case);
    }
    let [first, second, foreign] = units.try_into().expect("three units");
    let [own, other, hidden] = cases.try_into().expect("three cases");
    let unknown = uuid::Uuid::new_v4().to_string();

    let ask = async |action: &str, input: &Value| {
        let mut answer = post_availability(
            &app,
            action,
            caller.clone(),
            Some("clerk"),
            "case",
            input.clone(),
        )
        .await;
        if let Some(body) = answer.body.as_object_mut() {
            body.remove("traceId");
        }
        (answer.status, answer.body)
    };
    // The answer of the write, or of the condition read it depends on.
    let write = async |action: &str, input: &Value| {
        let post = async |path: String, body: Value| {
            read_resp(
                send(
                    &app,
                    Method::POST,
                    &format!("{path}?accessProfile=clerk"),
                    caller.clone(),
                    &[
                        ("content-type", "application/json"),
                        ("idempotency-key", &uuid::Uuid::new_v4().to_string()),
                    ],
                    serde_json::to_vec(&body).expect("body serializes"),
                )
                .await,
            )
            .await
        };
        let patched = match action {
            "move-case" | "move-and-note" => vec!["case"],
            "note-both" => vec!["case", "other"],
            _ => Vec::new(),
        };
        let mut body = json!({ "input": input });
        if !patched.is_empty() {
            let targets = patched
                .into_iter()
                .map(|name| (name.to_owned(), input[name].clone()))
                .collect::<Map<_, _>>();
            let conditions = post(
                format!("/v1/actions/{action}/target-conditions"),
                json!({ "input": targets }),
            )
            .await;
            if conditions.status != StatusCode::OK {
                return conditions;
            }
            body["preconditions"] = conditions.body["preconditions"].clone();
        }
        post(format!("/v1/actions/{action}"), body).await
    };

    // Each input stands beside one naming a Record that does not exist. The
    // dry run gives both the same whole answer.
    for (action, input, absent, available, status) in [
        (
            "move-case",
            json!({ "case": own, "unit": foreign }),
            json!({ "case": own, "unit": unknown }),
            json!(false),
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            "move-and-note",
            json!({ "case": own, "unit": foreign }),
            json!({ "case": own, "unit": unknown }),
            json!(false),
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            "open-case",
            json!({ "case": own, "unit": foreign }),
            json!({ "case": own, "unit": unknown }),
            json!(false),
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            "note-both",
            json!({ "case": own, "other": hidden }),
            json!({ "case": own, "other": unknown }),
            Value::Null,
            StatusCode::NOT_FOUND,
        ),
        (
            "open-in-new-unit",
            json!({ "case": own }),
            json!({ "case": own }),
            Value::Null,
            StatusCode::PRECONDITION_FAILED,
        ),
    ] {
        let answer = ask(action, &input).await;
        assert_eq!(answer.0, StatusCode::OK, "{action}: {}", answer.1);
        let availability = &answer.1["availability"];
        assert_eq!(
            availability["available"], available,
            "{action}: {availability}"
        );
        if available.is_null() {
            assert_eq!(
                availability["reason"], "dry-run",
                "{action}: {availability}"
            );
            assert_eq!(
                availability["notChecked"]["write-boundary"], "dry-run",
                "{action}: {availability}"
            );
        } else {
            assert_eq!(
                availability["reason"], "outside-boundary",
                "{action}: {availability}"
            );
        }
        assert_eq!(answer, ask(action, &absent).await, "{action}");
        let refused = write(action, &input).await;
        assert_eq!(refused.status, status, "{action}: {}", refused.body);
    }

    // A case out of reach is concealed exactly like one that does not exist.
    let concealed = ask("move-case", &json!({ "case": hidden, "unit": first })).await;
    assert_eq!(concealed.0, StatusCode::NOT_FOUND, "{}", concealed.1);
    assert_eq!(
        concealed,
        ask("move-case", &json!({ "case": unknown, "unit": first })).await
    );

    // A yes is followed by a write that succeeds.
    for (action, input) in [
        ("open-case", json!({ "case": own, "unit": second })),
        ("move-and-note", json!({ "case": other, "unit": second })),
        ("move-case", json!({ "case": own, "unit": second })),
    ] {
        let answer = ask(action, &input).await;
        let availability = &answer.1["availability"];
        assert_eq!(availability["available"], true, "{action}: {}", answer.1);
        assert!(
            availability["checked"]
                .as_array()
                .expect("checked")
                .contains(&json!("write-boundary")),
            "{action}: {availability}"
        );
        let written = write(action, &input).await;
        assert_eq!(written.status, StatusCode::OK, "{action}: {}", written.body);
    }

    // A Proposal Action answers from its guards alone, and says that it did
    // not check the boundary.
    let inline = read_resp(
        send(
            &app,
            Method::GET,
            &format!("/v1/records/cases/{own}?include=actions&accessProfile=clerk"),
            caller.clone(),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(inline.status, StatusCode::OK, "{}", inline.body);
    let proposal = inline
        .body
        .pointer("/actions")
        .or_else(|| inline.body.pointer("/data/actions"))
        .and_then(Value::as_array)
        .and_then(|actions| {
            actions
                .iter()
                .find(|action| action["action"] == "propose-move")
        })
        .unwrap_or_else(|| panic!("{}", inline.body));
    assert_eq!(
        proposal["availability"]["notChecked"]["write-boundary"], "dry-run",
        "{proposal}"
    );

    database.cleanup().await;
}

/// A clerk reads only booked visits. Each Action reaches further or less far
/// than that read, or exactly as far.
fn visits_project() -> Value {
    let text = |id: &str| json!({ "id": id, "type": "string", "maximumLength": 80, "required": true, "classification": "internal" });
    let visit = json!({ "id": "visit", "type": "reference", "target": "visit", "required": true, "classification": "internal" });
    let action = |set: Value| {
        json!({
            "execution": { "mode": "immediate" },
            "inputs": [visit],
            "plan": { "type": "fixed", "effects": [{
                "id": "change", "target": { "fromInput": "visit" }, "operation": "patch", "set": set
            }] }
        })
    };
    let ready = json!({ "targets": [{
        "input": "visit",
        "when": { "field": "note", "equals": "ready" },
        "reason": "not-ready",
        "label": "Not ready."
    }] });
    let mut record_visit = action(json!({ "status": { "value": "visited" } }));
    record_visit["commitGuards"] = ready.clone();
    let mut propose_visit = record_visit.clone();
    propose_visit["execution"] = json!({
        "mode": "proposal",
        "proposal": {
            "review": { "type": "none" },
            "application": { "mode": "manual" },
            "retention": { "mode": "operator-erase" }
        }
    });
    let booked = json!([{ "field": "status", "operator": "equals", "value": "booked" }]);
    let north = json!([{ "field": "zone", "operator": "equals", "value": "north" }]);
    let unrestricted = json!("unrestricted");
    let grant = |action: &str, boundaries: &Value| {
        json!({
            "action": action,
            "operations": ["invoke"],
            "targets": [{ "recordType": "visit", "rowBoundaries": boundaries }],
            "results": ["change"]
        })
    };
    let fields = json!(["status", "zone", "note"]);
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "avail-boundaries",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://avail-boundaries.example.test",
            "timezone": "UTC"
        },
        "datasets": { "visits": {} },
        "recordTypes": {
            "visit": {
                "primaryDataset": "visits", "route": "visits", "mutationMode": "mutable", "classification": "internal",
                "fields": [text("status"), text("zone"), text("note")]
            }
        },
        "actions": {
            "record-visit": record_visit,
            "propose-visit": propose_visit,
            "annotate-booked": action(json!({ "note": { "value": "seen" } })),
            "annotate-north": action(json!({ "note": { "value": "seen" } })),
            "send-north": action(json!({ "zone": { "value": "north" } })),
            "send-south": action(json!({ "zone": { "value": "south" } }))
        },
        "accessProfiles": {
            "admin": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:write"],
                "permissions": { "records": [{
                    "recordType": "visit", "operations": ["create", "get"],
                    "readableFields": fields, "writableFields": fields, "rowBoundaries": "unrestricted"
                }] }
            },
            "clerk": {
                "principalClaim": "registry_principal",
                "requiredScopes": ["actions:invoke"],
                "permissions": {
                    "records": [{
                        "recordType": "visit", "operations": ["get", "list"],
                        "readableFields": fields, "rowBoundaries": booked
                    }],
                    "actions": [
                        grant("record-visit", &unrestricted),
                        grant("annotate-booked", &booked),
                        grant("annotate-north", &north),
                        grant("send-north", &north),
                        grant("send-south", &north),
                        { "action": "propose-visit", "operations": ["start"], "targets": [
                            { "recordType": "visit", "rowBoundaries": "unrestricted" }
                        ] }
                    ],
                    "proposals": [{
                        "action": "propose-visit",
                        "operations": ["get", "list", "edit", "submit", "cancel", "apply"],
                        "party": "owner",
                        "readableInputs": ["visit"],
                        "targets": [{ "recordType": "visit", "rowBoundaries": "unrestricted" }]
                    }]
                }
            }
        }
    })
}

async fn create_visit(app: &axum::Router, status: &str, zone: &str, note: &str) -> String {
    create_record(
        app,
        "visits",
        clerk_claims("zone-a"),
        json!({ "status": status, "zone": zone, "note": note }),
        &uuid::Uuid::new_v4().to_string(),
    )
    .await
    .0
}

/// The clerk's availability answer without the parts that differ per request.
async fn ask_visit(app: &axum::Router, action: &str, visit: &str) -> (StatusCode, Value) {
    let mut answer = post_availability(
        app,
        action,
        clerk_claims("zone-a"),
        Some("clerk"),
        "visit",
        json!({ "visit": visit }),
    )
    .await;
    if let Some(body) = answer.body.as_object_mut() {
        body.remove("traceId");
    }
    (answer.status, answer.body)
}

async fn read_visit(app: &axum::Router, visit: &str) -> (StatusCode, Value) {
    let mut answer = read_resp(
        send(
            app,
            Method::GET,
            &format!("/v1/records/visits/{visit}?include=actions&accessProfile=clerk"),
            clerk_claims("zone-a"),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    if let Some(body) = answer.body.as_object_mut() {
        body.remove("traceId");
    }
    (answer.status, answer.body)
}

fn inline_availability<'a>(body: &'a Value, action: &str) -> &'a Value {
    body["actions"]
        .as_array()
        .and_then(|actions| actions.iter().find(|entry| entry["action"] == action))
        .map(|entry| &entry["availability"])
        .unwrap_or_else(|| panic!("no {action} in {body}"))
}

/// What Invoke answers, or the condition read it depends on.
async fn invoke_visit(app: &axum::Router, action: &str, visit: &str) -> (StatusCode, Value) {
    let post = async |path: String, body: Value| {
        read_resp(
            send(
                app,
                Method::POST,
                &format!("{path}?accessProfile=clerk"),
                clerk_claims("zone-a"),
                &[
                    ("content-type", "application/json"),
                    ("idempotency-key", &uuid::Uuid::new_v4().to_string()),
                ],
                serde_json::to_vec(&body).expect("body serializes"),
            )
            .await,
        )
        .await
    };
    let input = json!({ "visit": visit });
    let conditions = post(
        format!("/v1/actions/{action}/target-conditions"),
        json!({ "input": input }),
    )
    .await;
    if conditions.status != StatusCode::OK {
        return (conditions.status, conditions.body);
    }
    let answer = post(
        format!("/v1/actions/{action}"),
        json!({ "input": input, "preconditions": conditions.body["preconditions"] }),
    )
    .await;
    (answer.status, answer.body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn availability_answers_an_action_that_reaches_past_the_record_read() {
    let database = TestDatabase::create(8).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, visits_project(), &[], "avail-boundaries-pkg").await;

    // The Action takes the Record out of what the clerk may read.
    let ready = create_visit(&app, "booked", "north", "ready").await;
    let (status, body) = ask_visit(&app, "record-visit", &ready).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["availability"]["available"], true, "{body}");
    let (status, body) = read_visit(&app, &ready).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let inline = inline_availability(&body, "record-visit");
    assert_eq!(inline["available"], true, "{inline}");
    let proposal = inline_availability(&body, "propose-visit");
    assert_eq!(proposal["available"], true, "{proposal}");

    // A guard still decides, and still names itself.
    let waiting = create_visit(&app, "booked", "north", "waiting").await;
    let (status, body) = ask_visit(&app, "record-visit", &waiting).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (inline_status, inline_body) = read_visit(&app, &waiting).await;
    assert_eq!(inline_status, StatusCode::OK, "{inline_body}");
    for availability in [
        &body["availability"],
        inline_availability(&inline_body, "record-visit"),
        inline_availability(&inline_body, "propose-visit"),
    ] {
        assert_eq!(availability["available"], false, "{availability}");
        assert_eq!(
            availability["reason"], "guard-not-satisfied",
            "{availability}"
        );
        assert_eq!(availability["code"], "not-ready", "{availability}");
    }

    let (status, problem) = invoke_visit(&app, "record-visit", &waiting).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");
    assert_eq!(problem["code"], "action.guard-failed", "{problem}");
    assert_eq!(problem["guardReason"], "not-ready", "{problem}");
    assert_eq!(problem["detail"], "Not ready.", "{problem}");
    assert_eq!(
        invoke_visit(&app, "record-visit", &ready).await.0,
        StatusCode::OK
    );
    // The write took the Record out of the read, so availability conceals it.
    assert_eq!(
        ask_visit(&app, "record-visit", &ready).await,
        ask_visit(&app, "record-visit", &uuid::Uuid::new_v4().to_string()).await
    );

    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn availability_answers_an_action_boundary_the_record_read_lacks() {
    let database = TestDatabase::create(8).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, visits_project(), &[], "avail-boundaries-pkg").await;
    let north = create_visit(&app, "booked", "north", "ready").await;
    let south = create_visit(&app, "booked", "south", "ready").await;

    // Inside the Action's boundary before the write. Only `send-south` leaves it.
    let (inline_status, inline_body) = read_visit(&app, &north).await;
    assert_eq!(inline_status, StatusCode::OK, "{inline_body}");
    for (action, available) in [
        ("annotate-booked", true),
        ("annotate-north", true),
        ("send-south", false),
    ] {
        let (status, body) = ask_visit(&app, action, &north).await;
        assert_eq!(status, StatusCode::OK, "{action}: {body}");
        for availability in [
            &body["availability"],
            inline_availability(&inline_body, action),
        ] {
            assert_eq!(
                availability["available"], available,
                "{action}: {availability}"
            );
            assert!(
                availability["checked"]
                    .as_array()
                    .expect("checked")
                    .contains(&json!("write-boundary")),
                "{action}: {availability}"
            );
            if !available {
                assert_eq!(
                    availability["reason"], "outside-boundary",
                    "{action}: {availability}"
                );
            }
        }
        let expected = if available {
            StatusCode::OK
        } else {
            StatusCode::PRECONDITION_FAILED
        };
        assert_eq!(invoke_visit(&app, action, &north).await.0, expected);
    }

    // The clerk reads this Record, and the Action may not touch it. The POST
    // refuses it as Invoke does, and the read says so beside the Record.
    let (inline_status, inline_body) = read_visit(&app, &south).await;
    assert_eq!(inline_status, StatusCode::OK, "{inline_body}");
    for action in ["annotate-north", "send-north"] {
        let refused = ask_visit(&app, action, &south).await;
        assert_eq!(refused.0, StatusCode::NOT_FOUND, "{action}: {}", refused.1);
        assert_eq!(
            invoke_visit(&app, action, &south).await.0,
            StatusCode::NOT_FOUND,
            "{action}"
        );
        let inline = inline_availability(&inline_body, action);
        assert_eq!(inline["available"], false, "{action}: {inline}");
        assert_eq!(inline["reason"], "outside-boundary", "{action}: {inline}");
    }
    assert_eq!(
        inline_availability(&inline_body, "annotate-booked")["available"],
        true,
        "{inline_body}"
    );

    // A list answers from the guards alone and says so.
    let listed = read_resp(
        send(
            &app,
            Method::GET,
            "/v1/records/visits?include=actions&actions=annotate-north&accessProfile=clerk",
            clerk_claims("zone-a"),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.body["actionsChecked"], json!(["guards"]));
    let items = listed.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 2, "{}", listed.body);
    for item in items {
        assert_eq!(
            inline_availability(item, "annotate-north")["available"],
            true,
            "{item}"
        );
    }

    database.cleanup().await;
}

/// The wider reach of an Action never tells the caller that a Record outside
/// their own read exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn availability_conceals_a_record_that_only_the_action_reaches() {
    let database = TestDatabase::create(8).await;
    let (app, _pool, _compiled, _identity) =
        build_app(&database, visits_project(), &[], "avail-boundaries-pkg").await;
    let hidden = create_visit(&app, "visited", "north", "ready").await;
    let missing = uuid::Uuid::new_v4().to_string();

    for action in [
        "record-visit",
        "annotate-booked",
        "annotate-north",
        "send-south",
    ] {
        let concealed = ask_visit(&app, action, &hidden).await;
        assert_eq!(
            concealed.0,
            StatusCode::NOT_FOUND,
            "{action}: {}",
            concealed.1
        );
        assert_eq!(
            concealed,
            ask_visit(&app, action, &missing).await,
            "{action}"
        );
    }
    let concealed = read_visit(&app, &hidden).await;
    assert_eq!(concealed.0, StatusCode::NOT_FOUND, "{}", concealed.1);
    assert_eq!(concealed, read_visit(&app, &missing).await);

    // Invoke reaches this Record and its guard fails, but the clerk may not
    // read the Record, so the refusal does not name the guard.
    let waiting = create_visit(&app, "visited", "north", "waiting").await;
    let (status, problem) = invoke_visit(&app, "record-visit", &waiting).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");
    assert_eq!(problem["code"], "precondition.failed", "{problem}");
    assert!(problem.get("guardReason").is_none(), "{problem}");
    assert!(!problem.to_string().contains("Not ready."), "{problem}");

    // Invoke tests the Action's boundary alone, so it accepts this Record.
    // Availability stays silent about it rather than widen the clerk's read.
    assert_eq!(
        invoke_visit(&app, "record-visit", &hidden).await.0,
        StatusCode::OK
    );

    database.cleanup().await;
}

/// The dry run reads the Record again after the first check. A Record that
/// left the Action's boundary in between is not answered as available, even
/// where the planned write would bring it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn availability_rechecks_the_action_boundary_on_the_row_the_dry_run_reads() {
    let database = TestDatabase::create(8).await;
    let (app, _pool, compiled, _identity) =
        build_app(&database, visits_project(), &[], "avail-boundaries-pkg").await;
    let visit = create_visit(&app, "booked", "north", "ready").await;
    let table = format!(
        "registry_data.\"{}\"",
        compiled.entities()["visit"].physical_table
    );
    let zone = &compiled.entities()["visit"].fields["zone"].physical_name;

    // Both reads take a share lock on the table. PostgreSQL grants locks in
    // the order they were asked for, so a writer that queues behind the first
    // read runs before the second.
    let (mut first, first_task) = database.connect_admin().await;
    let (second, second_task) = database.connect_admin().await;
    let blocker = first.transaction().await.expect("blocker begins");
    blocker
        .batch_execute(&format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
        .await
        .expect("blocker locks");
    let waiting = async |count: i64| {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            let queued: i64 = database
                .admin
                .query_one(
                    "SELECT count(*) FROM pg_locks WHERE relation = $1::text::regclass AND NOT granted",
                    &[&table],
                )
                .await
                .expect("locks read")
                .get(0);
            if queued == count {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{queued} of {count} sessions wait for the table"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let asked = tokio::spawn({
        let (app, visit) = (app.clone(), visit.clone());
        async move { ask_visit(&app, "send-north", &visit).await }
    });
    waiting(1).await;
    let moved = tokio::spawn({
        let sql = format!(
            "BEGIN; SET LOCAL session_replication_role = replica; \
             LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE; \
             UPDATE {table} SET \"{zone}\" = 'south' WHERE record_id = '{visit}'; COMMIT"
        );
        async move { second.batch_execute(&sql).await }
    });
    waiting(2).await;
    blocker.commit().await.expect("blocker releases");
    moved
        .await
        .expect("writer runs")
        .expect("writer moves the Record");
    let (status, body) = asked.await.expect("availability answers");
    first_task.abort();
    second_task.abort();

    assert_eq!(status, StatusCode::OK, "{body}");
    let availability = &body["availability"];
    assert_eq!(availability["available"], Value::Null, "{availability}");
    assert_eq!(availability["reason"], "not-disclosed", "{availability}");
    assert_eq!(
        availability["observedRevision"],
        Value::Null,
        "{availability}"
    );

    database.cleanup().await;
}
