// SPDX-License-Identifier: Apache-2.0
#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

#[path = "support/acting_for_echo.rs"]
mod acting_for_echo;

use acting_for_echo::send_and_check_echo;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::api::{authenticated_router, HttpService, ReadRuntimeIdentity, ReadinessProbe};
use registry_breg::audit::test_support::{capturing, AuditCapture};
use registry_breg::auth::{AuthenticatorIssuer, AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::compiler::compile_project;
use registry_breg::cursor::CursorCodec;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresRevisionReadService,
    PostgresSnapshotReadService, RegistryLockKey, RegistryStateTestIdentity,
};
use registry_breg::{parse_project_yaml, CompileProfile};
use registry_platform_audit::AuditProfile;
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{ActorKind, DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::{json, Value};
use zeroize::Zeroizing;

const AUDIENCE: &str = "urn:breg:acting-for-example-test";

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>> {
        Box::pin(async { true })
    }
}

struct ExampleHarness {
    _database: TestDatabase,
    app: axum::Router,
    idp: MockIdp,
    audit_capture: AuditCapture,
}

impl ExampleHarness {
    async fn start(example_dir: &str) -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/examples")
            .join(example_dir);
        let yaml = std::fs::read(dir.join("registry.yaml")).expect("example registry.yaml");
        let source = parse_project_yaml(&yaml).expect("example parses");
        let compiled = Arc::new(
            compile_project(&source, &[], CompileProfile::Production).unwrap_or_else(|err| {
                panic!("{example_dir} failed compile: {:?}", err.diagnostics())
            }),
        );
        let journeys =
            std::fs::read(dir.join("tests/journeys.yaml")).expect("example journeys.yaml");
        registry_breg::fixtures::validate_fixture_journeys(&journeys, &compiled)
            .unwrap_or_else(|err| panic!("{example_dir} journeys failed: {err}"));

        let database = TestDatabase::create(4).await;
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("admin installs btree_gist");
        database.provision_policy_roles(&compiled).await;
        let (migration, task) = database.connect_migration().await;
        install_compiled_schema(&migration, &compiled, &database.runtime_role)
            .await
            .expect("schema installs");
        let expected = initialize_compiled_registry_state_for_test(
            &migration,
            &database.runtime_role,
            &compiled,
            RegistryStateTestIdentity {
                package_id: example_dir,
                database_id: example_dir,
                label: "example-1",
            },
        )
        .await
        .expect("registry state initializes");
        task.abort();

        let idp = MockIdp::start().await;
        let verifier_config = oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()]);
        let issuer = AuthenticatorIssuer::new(
            "primary",
            verifier_config,
            Arc::new(JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                JwksFetcherConfig::defaults(),
                FetchUrlPolicy::https_or_loopback(),
            )),
        )
        .with_declared_kinds(DeclaredKinds::Issuer(ActorKind::Human));
        let authenticator = Arc::new(
            RegistryAuthenticator::with_issuers(
                &compiled,
                vec![issuer],
                AuthorityClaimConfig::new("sub", None),
            )
            .expect("authenticator builds"),
        );

        let pool = database
            .runtime_config
            .build_pool()
            .expect("runtime pool builds");
        let audit_profile =
            AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![0x42; 32]))
                .expect("audit profile builds");
        let (audit, audit_capture) = capturing(audit_profile);
        let cursors = Arc::new(
            CursorCodec::new(Zeroizing::new(vec![0x73; 32]), Duration::from_secs(300))
                .expect("cursor codec builds"),
        );
        let lock_key = RegistryLockKey::derive(example_dir).unwrap();
        let reads = Arc::new(PostgresRecordReadService::new(
            pool.clone(),
            Arc::clone(&compiled),
            expected.clone(),
            lock_key,
            Duration::from_secs(5),
            audit.clone(),
            Arc::clone(&cursors),
        ));
        let revisions = Arc::new(PostgresRevisionReadService::new(
            pool.clone(),
            Arc::clone(&compiled),
            expected.clone(),
            lock_key,
            Duration::from_secs(5),
            audit.clone(),
        ));
        let snapshots = Arc::new(PostgresSnapshotReadService::new(
            pool.clone(),
            Arc::clone(&compiled),
            expected.clone(),
            lock_key,
            Duration::from_secs(5),
            audit.clone(),
            Arc::clone(&cursors),
        ));
        let mutations = Arc::new(PostgresRecordMutationService::new(
            pool,
            Arc::clone(&compiled),
            expected.clone(),
            database.runtime_role.as_str(),
            lock_key,
            Duration::from_secs(5),
            audit,
        ));
        let identity = ReadRuntimeIdentity {
            package_revision: expected.activation_id,
            schema_fingerprint: expected.schema_fingerprint,
        };
        let service = Arc::new(
            HttpService::new(
                Arc::clone(&compiled),
                identity,
                reads,
                Arc::new(AlwaysReady),
                cursors,
            )
            .with_revisions(revisions)
            .with_snapshots(snapshots)
            .with_postgres_mutations(mutations),
        );
        let app = authenticated_router(service, authenticator);
        Self {
            _database: database,
            app,
            idp,
            audit_capture,
        }
    }

    fn token(&self, subject: &str, scope: &str) -> String {
        self.idp.mint_token(json!({
            "iss": self.idp.issuer(),
            "aud": AUDIENCE,
            "sub": subject,
            "scope": scope,
            "exp": 4_102_444_800_i64,
            "iat": 1_700_000_000_i64
        }))
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        token: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"));
        let mut has_ct = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            builder = builder.header(*k, *v);
        }
        let body_bytes = match body {
            Some(value) => {
                if !has_ct {
                    builder = builder.header("content-type", "application/json");
                }
                serde_json::to_vec(&value).unwrap()
            }
            None => Vec::new(),
        };
        let response =
            send_and_check_echo(&self.app, builder.body(Body::from(body_bytes)).unwrap()).await;
        let status = response.status();
        let resp_headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes).into_owned()}))
        };
        (status, resp_headers, json)
    }
}

#[tokio::test]
async fn guardian_for_child_example_enforces_window_acting_for_and_history() {
    let h = ExampleHarness::start("guardian-for-child").await;
    let registrar = h.token("registrar-1", "registry:guardianship:register");
    let guardian = h.token("guardian-1", "registry:guardianship:act");

    // Register two children: child1 has an active window, child2 has an expired window.
    let (s, _, c1) = h
        .send(
            Method::POST,
            "/v1/records/persons?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "c1")],
            Some(json!({"data": {"fullName": "Child One", "birthDate": "2018-04-12"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{c1}");
    let child1 = c1["data"]["recordId"].as_str().unwrap().to_owned();

    let (s, _, c2) = h
        .send(
            Method::POST,
            "/v1/records/persons?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "c2")],
            Some(json!({"data": {"fullName": "Child Two", "birthDate": "2019-09-03"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{c2}");
    let child2 = c2["data"]["recordId"].as_str().unwrap().to_owned();

    let (s, _, g1) = h
        .send(
            Method::POST,
            "/v1/records/guardianships?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "g1")],
            Some(json!({"data": {
                "person": child1,
                "guardianPrincipal": "guardian-1",
                "active": true,
                "validFrom": "2020-01-01T00:00:00Z",
                "validUntil": "2099-01-01T00:00:00Z"
            }})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{g1}");

    // Overlapping active window for the same child + guardian is refused by exclusion constraint.
    let (s, _, overlap) = h
        .send(
            Method::POST,
            "/v1/records/guardianships?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "g1-overlap")],
            Some(json!({"data": {
                "person": child1,
                "guardianPrincipal": "guardian-1",
                "active": true,
                "validFrom": "2025-01-01T00:00:00Z",
                "validUntil": "2099-06-01T00:00:00Z"
            }})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{overlap}");

    // Expired guardianship for child2.
    let (s, _, g2) = h
        .send(
            Method::POST,
            "/v1/records/guardianships?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "g2")],
            Some(json!({"data": {
                "person": child2,
                "guardianPrincipal": "guardian-1",
                "active": true,
                "validFrom": "2019-01-01T00:00:00Z",
                "validUntil": "2021-01-01T00:00:00Z"
            }})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{g2}");

    // GET /v1/acting-for/parties lists only child1, never expired child2, and carries no display name.
    let (s, _, parties) = h
        .send(Method::GET, "/v1/acting-for/parties", &guardian, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{parties}");
    assert_eq!(parties["parties"].as_array().unwrap().len(), 1, "{parties}");
    assert_eq!(parties["parties"][0]["party"], child1);
    assert_eq!(parties["parties"][0]["recordType"], "person");
    assert_eq!(
        parties["parties"][0]["sources"][0]["recordType"],
        "guardianship"
    );
    assert_eq!(
        parties["parties"][0]["sources"][0]["profiles"],
        json!(["guardian"])
    );
    assert!(!parties.to_string().contains("Child One"));

    // Guardian reads child1 with Registry-Acting-For: child1 and invokes submit-enrolment.
    let (s, _, got) = h
        .send(
            Method::GET,
            &format!("/v1/records/persons/{child1}?accessProfile=guardian"),
            &guardian,
            &[("registry-acting-for", &child1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{got}");

    let (s, _, receipt) = h
        .send(
            Method::POST,
            "/v1/actions/submit-enrolment?accessProfile=guardian",
            &guardian,
            &[
                ("idempotency-key", "enrol-1"),
                ("registry-acting-for", &child1),
            ],
            Some(json!({"input": {"personId": child1, "schoolName": "River Primary"}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["actingFor"], child1);
    let enrolment_id = receipt["results"]["enrolment"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Revision history records the child party, never the guardian actor.
    let (s, _, revs) = h
        .send(
            Method::GET,
            &format!("/v1/records/enrolments/{enrolment_id}/revisions?accessProfile=guardian"),
            &guardian,
            &[("registry-acting-for", &child1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revs}");
    assert_eq!(revs["items"][0]["changeContext"]["actingFor"], child1);
    assert!(!revs.to_string().contains("guardian-1"));

    // Expired child2 is refused with 403 acting-for.not-held.
    let (s, _, expired) = h
        .send(
            Method::GET,
            &format!("/v1/records/persons/{child2}?accessProfile=guardian"),
            &guardian,
            &[("registry-acting-for", &child2)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{expired}");
    assert_eq!(expired["code"], "acting-for.not-held");

    // Audit recorded committed membership row for the Action without raw UUIDs.
    let entries = h.audit_capture.entries();
    assert!(entries.iter().any(|e| {
        e["record"]["operationId"] == "actions.submit-enrolment.invoke"
            && e["record"]["outcome"] == "committed"
            && e["record"]["memberships"][0]["recordType"] == "guardianship"
            && e["record"].get("actingForReference").is_some()
    }));
}

#[tokio::test]
async fn household_head_example_narrows_writes_and_proposals_per_household() {
    let h = ExampleHarness::start("household-head").await;
    let registrar = h.token("registrar-1", "registry:households:register");
    let head = h.token("head-1", "registry:households:act");

    let (s, _, h1) = h
        .send(
            Method::POST,
            "/v1/records/households?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "hh1")],
            Some(json!({"data": {"householdCode": "HH-001", "address": "10 River Road"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{h1}");
    let hh1 = h1["data"]["recordId"].as_str().unwrap().to_owned();

    let (s, _, h2) = h
        .send(
            Method::POST,
            "/v1/records/households?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "hh2")],
            Some(json!({"data": {"householdCode": "HH-002", "address": "20 Hill Street"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{h2}");
    let hh2 = h2["data"]["recordId"].as_str().unwrap().to_owned();

    let mut headships = Vec::new();
    for (key, hh) in [("hd1", &hh1), ("hd2", &hh2)] {
        let (s, headers, body) = h
            .send(
                Method::POST,
                "/v1/records/household-headships?accessProfile=registrar",
                &registrar,
                &[("idempotency-key", key)],
                Some(json!({"data": {
                    "household": hh,
                    "principal": "head-1",
                    "active": true,
                    "validFrom": "2020-01-01T00:00:00Z",
                    "validUntil": "2099-01-01T00:00:00Z"
                }})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
        headships.push((
            body["data"]["recordId"].as_str().unwrap().to_owned(),
            headers.get("etag").unwrap().to_str().unwrap().to_owned(),
        ));
    }
    let (hd1_id, hd1_etag) = &headships[0];
    let (hd2_id, hd2_etag) = &headships[1];

    // Head acting for hh1 proposes and applies an application for hh1.
    let (s, headers, prop) = h
        .send(
            Method::POST,
            "/v1/actions/propose-application/proposals?accessProfile=household-head",
            &head,
            &[("idempotency-key", "p1"), ("registry-acting-for", &hh1)],
            Some(json!({"input": {"householdId": hh1, "programme": "energy-grant"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{prop}");
    assert_eq!(prop["actingFor"], hh1);
    let prop_id = prop["id"].as_str().unwrap().to_owned();
    let etag = headers.get("etag").unwrap().to_str().unwrap().to_owned();

    let (s, submit_headers, submitted) = h
        .send(
            Method::POST,
            &format!("/v1/proposals/{prop_id}/submit?accessProfile=household-head"),
            &head,
            &[
                ("idempotency-key", "p1-sub"),
                ("if-match", &etag),
                ("registry-acting-for", &hh1),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{submitted}");
    let submit_etag = submit_headers
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (s, _, applied) = h
        .send(
            Method::POST,
            &format!("/v1/proposals/{prop_id}/apply?accessProfile=household-head"),
            &head,
            &[
                ("idempotency-key", "p1-apply"),
                ("if-match", &submit_etag),
                ("registry-acting-for", &hh1),
            ],
            Some(json!({
                "submissionVersion": submitted["submissionVersion"],
                "effectDigest": submitted["effectDigest"]
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{applied}");
    let app_id = applied["application"]["resultLinks"][0]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Acting for hh1 cannot create a direct application for hh2.
    let (s, _, cross) = h
        .send(
            Method::POST,
            "/v1/records/benefit-applications?accessProfile=household-head",
            &head,
            &[("idempotency-key", "cross"), ("registry-acting-for", &hh1)],
            Some(
                json!({"data": {"household": hh2, "programme": "energy-grant", "status": "draft"}}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{cross}");
    assert_eq!(cross["code"], "write.outside-boundary");

    // Revision history shows hh1, never head-1.
    let (s, _, revs) = h
        .send(
            Method::GET,
            &format!(
                "/v1/records/benefit-applications/{app_id}/revisions?accessProfile=household-head"
            ),
            &head,
            &[("registry-acting-for", &hh1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revs}");
    assert_eq!(revs["items"][0]["changeContext"]["actingFor"], hh1);
    assert!(!revs.to_string().contains("head-1"));

    // Revoking hh1 headship (active: false) immediately ends access and removes hh1 from parties.
    let (s, _, body) = h
        .send(
            Method::PATCH,
            &format!("/v1/records/household-headships/{hd1_id}?accessProfile=registrar"),
            &registrar,
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "revoke-hd1"),
                ("if-match", hd1_etag),
            ],
            Some(json!([{"op": "replace", "path": "/data/active", "value": false}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, _, revoked_read) = h
        .send(
            Method::GET,
            &format!("/v1/records/benefit-applications/{app_id}?accessProfile=household-head"),
            &head,
            &[("registry-acting-for", &hh1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{revoked_read}");
    assert_eq!(revoked_read["code"], "acting-for.not-held");

    // Expiring hh2 headship (validUntil in the past) immediately ends access and leaves parties empty.
    let (s, _, body) = h
        .send(
            Method::PATCH,
            &format!("/v1/records/household-headships/{hd2_id}?accessProfile=registrar"),
            &registrar,
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "expire-hd2"),
                ("if-match", hd2_etag),
            ],
            Some(json!([{"op": "replace", "path": "/data/validUntil", "value": "2021-01-01T00:00:00Z"}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, _, expired_read) = h
        .send(
            Method::GET,
            "/v1/records/benefit-applications?accessProfile=household-head",
            &head,
            &[("registry-acting-for", &hh2)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{expired_read}");
    assert_eq!(expired_read["code"], "acting-for.not-held");

    let (s, _, parties_after) = h
        .send(Method::GET, "/v1/acting-for/parties", &head, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{parties_after}");
    assert_eq!(parties_after["parties"], json!([]));
}

#[tokio::test]
async fn service_agent_example_isolates_tax_mandate_from_licensing_and_other_clients() {
    let h = ExampleHarness::start("service-agent").await;
    let registrar = h.token("registrar-1", "registry:mandates:register");
    let accountant = h.token("accountant-1", "registry:tax:act registry:licensing:act");

    let (s, _, a) = h
        .send(
            Method::POST,
            "/v1/records/organizations?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "org-a")],
            Some(json!({"data": {"name": "Client Alpha Ltd"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    let org_a = a["data"]["recordId"].as_str().unwrap().to_owned();

    let (s, _, b) = h
        .send(
            Method::POST,
            "/v1/records/organizations?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "org-b")],
            Some(json!({"data": {"name": "Client Beta Ltd"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let org_b = b["data"]["recordId"].as_str().unwrap().to_owned();

    let mut mandates = Vec::new();
    for (key, org) in [("tm-a", &org_a), ("tm-b", &org_b)] {
        let (s, headers, body) = h
            .send(
                Method::POST,
                "/v1/records/tax-mandates?accessProfile=registrar",
                &registrar,
                &[("idempotency-key", key)],
                Some(json!({"data": {
                    "organization": org,
                    "agentPrincipal": "accountant-1",
                    "active": true,
                    "validFrom": "2020-01-01T00:00:00Z",
                    "validUntil": "2099-01-01T00:00:00Z"
                }})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
        mandates.push((
            body["data"]["recordId"].as_str().unwrap().to_owned(),
            headers.get("etag").unwrap().to_str().unwrap().to_owned(),
        ));
    }
    let (tm_a_id, tm_a_etag) = &mandates[0];
    let (tm_b_id, tm_b_etag) = &mandates[1];

    // GET /v1/acting-for/parties lists both clients under tax-mandate with tax-agent only.
    let (s, _, parties) = h
        .send(
            Method::GET,
            "/v1/acting-for/parties",
            &accountant,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{parties}");
    let listed = parties["parties"].as_array().unwrap();
    assert_eq!(listed.len(), 2, "{parties}");
    for entry in listed {
        assert_eq!(entry["sources"].as_array().unwrap().len(), 1);
        assert_eq!(entry["sources"][0]["recordType"], "tax-mandate");
        assert_eq!(entry["sources"][0]["profiles"], json!(["tax-agent"]));
    }

    // Acting for org_a files tax for org_a.
    let (s, _, filing) = h
        .send(
            Method::POST,
            "/v1/records/tax-filings?accessProfile=tax-agent",
            &accountant,
            &[("idempotency-key", "tf-a"), ("registry-acting-for", &org_a)],
            Some(json!({"data": {"organization": org_a, "taxYear": "2026", "status": "filed"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{filing}");

    // Acting for org_a cannot file tax for org_b.
    let (s, _, wrong_client) = h
        .send(
            Method::POST,
            "/v1/records/tax-filings?accessProfile=tax-agent",
            &accountant,
            &[
                ("idempotency-key", "tf-cross"),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({"data": {"organization": org_b, "taxYear": "2026", "status": "filed"}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{wrong_client}");
    assert_eq!(wrong_client["code"], "write.outside-boundary");

    // Holding tax-mandate NEVER admits licensing-agent for org_a even with licensing scope.
    let (s, _, wrong_service) = h
        .send(
            Method::POST,
            "/v1/records/licence-applications?accessProfile=licensing-agent",
            &accountant,
            &[("idempotency-key", "lic-a"), ("registry-acting-for", &org_a)],
            Some(json!({"data": {"organization": org_a, "licenceKind": "retail", "status": "draft"}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{wrong_service}");
    assert_eq!(wrong_service["code"], "acting-for.not-held");

    // Revoking tax-mandate for org_a (active: false) immediately ends tax access for org_a.
    let (s, _, body) = h
        .send(
            Method::PATCH,
            &format!("/v1/records/tax-mandates/{tm_a_id}?accessProfile=registrar"),
            &registrar,
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "revoke-tm-a"),
                ("if-match", tm_a_etag),
            ],
            Some(json!([{"op": "replace", "path": "/data/active", "value": false}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, _, revoked_tax) = h
        .send(
            Method::GET,
            "/v1/records/tax-filings?accessProfile=tax-agent",
            &accountant,
            &[("registry-acting-for", &org_a)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{revoked_tax}");
    assert_eq!(revoked_tax["code"], "acting-for.not-held");

    // Expiring tax-mandate for org_b (validUntil in the past) immediately ends tax access for org_b.
    let (s, _, body) = h
        .send(
            Method::PATCH,
            &format!("/v1/records/tax-mandates/{tm_b_id}?accessProfile=registrar"),
            &registrar,
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "expire-tm-b"),
                ("if-match", tm_b_etag),
            ],
            Some(json!([{"op": "replace", "path": "/data/validUntil", "value": "2021-01-01T00:00:00Z"}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, _, expired_tax) = h
        .send(
            Method::GET,
            "/v1/records/tax-filings?accessProfile=tax-agent",
            &accountant,
            &[("registry-acting-for", &org_b)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{expired_tax}");
    assert_eq!(expired_tax["code"], "acting-for.not-held");

    let (s, _, parties_after) = h
        .send(
            Method::GET,
            "/v1/acting-for/parties",
            &accountant,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{parties_after}");
    assert_eq!(parties_after["parties"], json!([]));
}

#[tokio::test]
async fn delegated_access_example_separates_read_only_and_acting_delegates() {
    let h = ExampleHarness::start("delegated-access").await;
    let registrar = h.token("registrar-1", "registry:delegates:register");
    let observer = h.token(
        "observer-1",
        "registry:delegates:read registry:delegates:act",
    );
    let actor = h.token("actor-1", "registry:delegates:act");

    let (s, _, org) = h
        .send(
            Method::POST,
            "/v1/records/organizations?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "org-1")],
            Some(json!({"data": {"name": "Harbour Cooperative"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{org}");
    let org_id = org["data"]["recordId"].as_str().unwrap().to_owned();

    let (s, _, _) = h
        .send(
            Method::POST,
            "/v1/records/read-only-mandates?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "ro-1")],
            Some(json!({"data": {
                "organization": org_id,
                "delegatePrincipal": "observer-1",
                "active": true,
                "validFrom": "2020-01-01T00:00:00Z",
                "validUntil": "2099-01-01T00:00:00Z"
            }})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);

    let (s, _, _) = h
        .send(
            Method::POST,
            "/v1/records/acting-mandates?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "act-1")],
            Some(json!({"data": {
                "organization": org_id,
                "delegatePrincipal": "actor-1",
                "active": true,
                "validFrom": "2020-01-01T00:00:00Z",
                "validUntil": "2099-01-01T00:00:00Z"
            }})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);

    // Acting delegate creates a filing with Registry-Acting-For.
    let (s, _, created) = h
        .send(
            Method::POST,
            "/v1/records/filings?accessProfile=acting-delegate",
            &actor,
            &[("idempotency-key", "fil-1"), ("registry-acting-for", &org_id)],
            Some(json!({"data": {"organization": org_id, "referenceCode": "FIL-001", "status": "submitted"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let filing_id = created["data"]["recordId"].as_str().unwrap().to_owned();

    // Observer reads the filing under observer-delegate, and sees only observer-delegate in parties.
    let (s, _, parties) = h
        .send(Method::GET, "/v1/acting-for/parties", &observer, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{parties}");
    assert_eq!(
        parties["parties"][0]["sources"][0]["profiles"],
        json!(["observer-delegate"])
    );

    let (s, _, read) = h
        .send(
            Method::GET,
            &format!("/v1/records/filings/{filing_id}?accessProfile=observer-delegate"),
            &observer,
            &[("registry-acting-for", &org_id)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{read}");

    // Observer cannot escalate to acting-delegate even with both scopes.
    let (s, _, refused) = h
        .send(
            Method::POST,
            "/v1/records/filings?accessProfile=acting-delegate",
            &observer,
            &[("idempotency-key", "fil-escalate"), ("registry-acting-for", &org_id)],
            Some(json!({"data": {"organization": org_id, "referenceCode": "FIL-002", "status": "submitted"}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "acting-for.not-held");
}

#[tokio::test]
async fn single_record_delegation_example_bounds_one_case_and_non_writing_action() {
    let h = ExampleHarness::start("single-record-delegation").await;
    let registrar = h.token("registrar-1", "registry:cases:register");
    let delegate = h.token("delegate-1", "registry:cases:delegate");

    let (s, _, c1) = h
        .send(
            Method::POST,
            "/v1/records/cases?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "case-1")],
            Some(json!({"data": {"caseNumber": "CASE-001", "summary": "Delegated case"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{c1}");
    let case1 = c1["data"]["recordId"].as_str().unwrap().to_owned();

    let (s, _, c2) = h
        .send(
            Method::POST,
            "/v1/records/cases?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "case-2")],
            Some(json!({"data": {"caseNumber": "CASE-002", "summary": "Other case"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{c2}");
    let case2 = c2["data"]["recordId"].as_str().unwrap().to_owned();

    let (s, _, _) = h
        .send(
            Method::POST,
            "/v1/records/case-delegations?accessProfile=registrar",
            &registrar,
            &[("idempotency-key", "del-1")],
            Some(json!({"data": {
                "case": case1,
                "delegatePrincipal": "delegate-1",
                "active": true,
                "validFrom": "2020-01-01T00:00:00Z",
                "validUntil": "2099-01-01T00:00:00Z"
            }})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);

    // GET /v1/acting-for/parties lists case1 with recordType "case".
    let (s, _, parties) = h
        .send(Method::GET, "/v1/acting-for/parties", &delegate, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{parties}");
    assert_eq!(parties["parties"].as_array().unwrap().len(), 1);
    assert_eq!(parties["parties"][0]["party"], case1);
    assert_eq!(parties["parties"][0]["recordType"], "case");

    // Delegate reads case1 and adds a note without writing case1 itself.
    let (s, _, got) = h
        .send(
            Method::GET,
            &format!("/v1/records/cases/{case1}?accessProfile=case-delegate"),
            &delegate,
            &[("registry-acting-for", &case1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{got}");

    let (s, _, receipt) = h
        .send(
            Method::POST,
            "/v1/actions/add-case-note?accessProfile=case-delegate",
            &delegate,
            &[
                ("idempotency-key", "note-1"),
                ("registry-acting-for", &case1),
            ],
            Some(json!({"input": {"caseId": case1, "body": "Checked supporting evidence"}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["actingFor"], case1);
    let note_id = receipt["results"]["note"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Revision history of case-note shows case1 as actingFor.
    let (s, _, revs) = h
        .send(
            Method::GET,
            &format!("/v1/records/case-notes/{note_id}/revisions?accessProfile=case-delegate"),
            &delegate,
            &[("registry-acting-for", &case1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revs}");
    assert_eq!(revs["items"][0]["changeContext"]["actingFor"], case1);

    // Unassigned case2 is refused with 403 acting-for.not-held.
    let (s, _, refused) = h
        .send(
            Method::GET,
            &format!("/v1/records/cases/{case2}?accessProfile=case-delegate"),
            &delegate,
            &[("registry-acting-for", &case2)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "acting-for.not-held");
}
