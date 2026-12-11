// SPDX-License-Identifier: Apache-2.0

use super::{
    membership_fixture, membership_write_project, postgres_harness::TestDatabase, AlwaysReady,
};
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use registry_breg::api::{authenticated_router, HttpService, ReadRuntimeIdentity};
use registry_breg::auth::{AuthenticatorIssuer, AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::compiler::compile_project;
use registry_breg::cursor::CursorCodec;
use registry_breg::package::{
    change_set_to_applicable_migration_plan, compiled_registry_change_set_from_baseline,
    CompiledRegistryMigrationBaseline,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    managed_schema_fingerprint, reconcile_compiled_runtime_acl_for_test, ExpectedManagedCatalog,
    PostgresRecordMutationService, PostgresRecordReadService, RegistryLockKey,
    RegistryStateTestIdentity,
};
use registry_breg::{parse_project_json, CompileProfile, CompiledRegistry};
use registry_platform_audit::AuditProfile;
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{ActorKind, DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::error::SqlState;
use tower::ServiceExt as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const AUDIENCE: &str = "urn:breg:membership-validity";

fn validity_project() -> Value {
    let mut project = membership_write_project::proposal_project();
    let fields = project["recordTypes"]["membership"]["fields"]
        .as_array_mut()
        .unwrap();
    fields.push(json!({"id": "valid-from", "type": "timestamp", "classification": "internal"}));
    fields.push(json!({"id": "valid-until", "type": "timestamp", "classification": "internal"}));
    project["recordTypes"]["membership"]["membership"]["validity"] = json!({
        "from": "valid-from",
        "until": "valid-until"
    });
    // Let steward read and write the window fields when managing memberships.
    let steward_membership = &mut project["accessProfiles"]["steward"]["permissions"]["records"][1];
    steward_membership["readableFields"]
        .as_array_mut()
        .unwrap()
        .extend([json!("valid-from"), json!("valid-until")]);
    steward_membership["writableFields"]
        .as_array_mut()
        .unwrap()
        .extend([json!("valid-from"), json!("valid-until")]);
    // Remove hooks so this focused test does not need hook delivery config.
    project["recordTypes"]["facility"]
        .as_object_mut()
        .unwrap()
        .remove("hooks");
    project
}

struct ValidityFixture {
    database: TestDatabase,
    registry: Arc<CompiledRegistry>,
    app: axum::Router,
    idp: MockIdp,
}

impl ValidityFixture {
    async fn create() -> Self {
        let project = validity_project();
        let bytes = serde_json::to_vec(&project).unwrap();
        let compiled = Arc::new(
            compile_project(
                &parse_project_json(&bytes).unwrap(),
                &[],
                CompileProfile::Production,
            )
            .expect("validity project compiles"),
        );
        assert!(compiled.ddl().requires_btree_gist);
        let database = TestDatabase::create(4).await;
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("admin installs btree_gist");
        let (migration, task) = database.connect_migration().await;
        install_compiled_schema(&migration, &compiled, &database.runtime_role)
            .await
            .expect("validity schema installs");
        let identity = initialize_compiled_registry_state_for_test(
            &migration,
            &database.runtime_role,
            &compiled,
            RegistryStateTestIdentity {
                package_id: "membership-validity",
                database_id: "membership-validity-db",
                label: "membership-validity-1",
            },
        )
        .await
        .expect("validity registry state initializes");
        task.abort();

        let pool = database.runtime_config.build_pool().unwrap();
        let lock_key = RegistryLockKey::derive("membership-validity").unwrap();
        let audit = database
            .audit(AuditProfile::production_from_secret_bytes(vec![0x51; 32].into()).unwrap());
        let cursors = Arc::new(
            CursorCodec::new(Zeroizing::new(vec![0x41; 32]), Duration::from_secs(300)).unwrap(),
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
            pool,
            compiled.clone(),
            identity.clone(),
            "membership-validity",
            lock_key,
            Duration::from_secs(2),
            audit,
        ));
        let idp = MockIdp::start().await;
        let issuer = AuthenticatorIssuer::new(
            "fixture",
            oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()]),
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
            .unwrap(),
        );
        let service = Arc::new(
            HttpService::new(
                compiled.clone(),
                ReadRuntimeIdentity {
                    package_revision: identity.activation_id.clone(),
                    schema_fingerprint: identity.schema_fingerprint.clone(),
                },
                records,
                Arc::new(AlwaysReady),
                cursors,
            )
            .with_postgres_mutations(mutations),
        );
        let app = authenticated_router(service, authenticator);
        Self {
            database,
            registry: compiled,
            app,
            idp,
        }
    }

    fn token(&self, sub: &str, scope: &str) -> String {
        self.idp.mint_token(json!({
            "iss": self.idp.issuer(),
            "aud": AUDIENCE,
            "sub": sub,
            "client_id": "test-client",
            "scope": scope,
            "exp": 4_102_444_800_i64,
            "iat": 1_700_000_000_i64
        }))
    }

    async fn send_with_if_match(
        &self,
        method: Method,
        uri: &str,
        token: &str,
        idempotency_key: Option<&str>,
        if_match: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"));
        if let Some(key) = idempotency_key {
            builder = builder.header("idempotency-key", key);
        }
        if let Some(etag) = if_match {
            builder = builder.header("if-match", etag);
        }
        let body = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&value).unwrap())
            }
            None => Body::empty(),
        };
        let response = self
            .app
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
        (status, value)
    }

    async fn send(
        &self,
        method: Method,
        uri: &str,
        token: &str,
        idempotency_key: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.send_with_if_match(method, uri, token, idempotency_key, None, body)
            .await
    }

    async fn create_org(&self, steward: &str, name: &str, key: &str) -> String {
        let (status, body) = self
            .send(
                Method::POST,
                "/v1/records/organizations?accessProfile=steward",
                steward,
                Some(key),
                Some(json!({"data": {"name": name, "owner": "member-a"}})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "create org {name}: {body}");
        body["data"]["recordId"].as_str().unwrap().to_owned()
    }

    async fn create_membership(
        &self,
        steward: &str,
        org: &str,
        principal: &str,
        valid_from: Option<&str>,
        valid_until: Option<&str>,
        key: &str,
    ) -> (StatusCode, Value) {
        let mut doc = json!({
            "organization": org,
            "principal": principal,
            "active": true
        });
        if let Some(from) = valid_from {
            doc["validFrom"] = json!(from);
        }
        if let Some(until) = valid_until {
            doc["validUntil"] = json!(until);
        }
        self.send(
            Method::POST,
            "/v1/records/memberships?accessProfile=steward",
            steward,
            Some(key),
            Some(json!({"data": doc})),
        )
        .await
    }

    async fn create_facility_as_steward(
        &self,
        steward: &str,
        org: &str,
        label: &str,
        key: &str,
    ) -> String {
        let (status, body) = self
            .send(
                Method::POST,
                "/v1/records/facilities?accessProfile=steward",
                steward,
                Some(key),
                Some(json!({"data": {"organization": org, "label": label}})),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "create facility {label}: {body}"
        );
        body["data"]["recordId"].as_str().unwrap().to_owned()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_membership_validity_enforces_expiry_and_future_start_across_all_surfaces() {
    let fixture = ValidityFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-a", "");

    let org_current = fixture.create_org(&steward, "Current Org", "org-cur").await;
    let org_expired = fixture.create_org(&steward, "Expired Org", "org-exp").await;
    let org_future = fixture.create_org(&steward, "Future Org", "org-fut").await;
    let org_unbounded = fixture
        .create_org(&steward, "Unbounded Org", "org-unb")
        .await;

    // Seed one facility per org via steward.
    let fac_current = fixture
        .create_facility_as_steward(&steward, &org_current, "fac-current", "f-cur")
        .await;
    let fac_expired = fixture
        .create_facility_as_steward(&steward, &org_expired, "fac-expired", "f-exp")
        .await;
    let fac_future = fixture
        .create_facility_as_steward(&steward, &org_future, "fac-future", "f-fut")
        .await;
    let fac_unbounded = fixture
        .create_facility_as_steward(&steward, &org_unbounded, "fac-unbounded", "f-unb")
        .await;

    // Install active memberships with different validity windows (active=true on all).
    let (s, b) = fixture
        .create_membership(
            &steward,
            &org_current,
            "member-a",
            Some("2020-01-01T00:00:00Z"),
            Some("2099-01-01T00:00:00Z"),
            "m-cur",
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, b) = fixture
        .create_membership(
            &steward,
            &org_expired,
            "member-a",
            Some("2020-01-01T00:00:00Z"),
            Some("2021-01-01T00:00:00Z"),
            "m-exp",
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, b) = fixture
        .create_membership(
            &steward,
            &org_future,
            "member-a",
            Some("2098-01-01T00:00:00Z"),
            Some("2099-01-01T00:00:00Z"),
            "m-fut",
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, b) = fixture
        .create_membership(&steward, &org_unbounded, "member-a", None, None, "m-unb")
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");

    // 1. Reads: GET and LIST admit current + unbounded, refuse expired + future.
    for id in [&fac_current, &fac_unbounded] {
        let (s, _) = fixture
            .send(
                Method::GET,
                &format!("/v1/records/facilities/{id}?accessProfile=member"),
                &member,
                None,
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "expected current/unbounded read to pass");
    }
    for id in [&fac_expired, &fac_future] {
        let (s, _) = fixture
            .send(
                Method::GET,
                &format!("/v1/records/facilities/{id}?accessProfile=member"),
                &member,
                None,
                None,
            )
            .await;
        assert_eq!(
            s,
            StatusCode::NOT_FOUND,
            "expected expired/future read to be refused"
        );
    }
    let (s, list) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities?accessProfile=member",
            &member,
            None,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let visible_ids: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["recordId"].as_str().unwrap())
        .collect();
    assert!(visible_ids.contains(&fac_current.as_str()));
    assert!(visible_ids.contains(&fac_unbounded.as_str()));
    assert!(!visible_ids.contains(&fac_expired.as_str()));
    assert!(!visible_ids.contains(&fac_future.as_str()));

    // 2. Direct writes (Create): current & unbounded succeed, expired & future refused.
    for (org, label, key, expected) in [
        (&org_current, "direct-cur", "dc-1", StatusCode::CREATED),
        (&org_unbounded, "direct-unb", "dc-2", StatusCode::CREATED),
        (&org_expired, "direct-exp", "dc-3", StatusCode::FORBIDDEN),
        (&org_future, "direct-fut", "dc-4", StatusCode::FORBIDDEN),
    ] {
        let (s, b) = fixture
            .send(
                Method::POST,
                "/v1/records/facilities?accessProfile=member",
                &member,
                Some(key),
                Some(json!({"data": {"organization": org, "label": label}})),
            )
            .await;
        assert_eq!(s, expected, "direct create {label}: {b}");
    }

    // 3. Immediate Actions: current succeeds, expired & future refused.
    for (org, label, key, expected) in [
        (&org_current, "act-cur", "ac-1", StatusCode::OK),
        (
            &org_expired,
            "act-exp",
            "ac-2",
            StatusCode::PRECONDITION_FAILED,
        ),
        (
            &org_future,
            "act-fut",
            "ac-3",
            StatusCode::PRECONDITION_FAILED,
        ),
    ] {
        let (s, b) = fixture
            .send(
                Method::POST,
                "/v1/actions/register-facility?accessProfile=member",
                &member,
                Some(key),
                Some(json!({"input": {"organization": org, "label": label}})),
            )
            .await;
        assert_eq!(s, expected, "action {label}: {b}");
    }

    // 4. Proposals: current start + submit + apply succeed; expired & future submit refused.
    let (s, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            Some("prop-cur"),
            Some(json!({"input": {"organization": org_current, "label": "prop-cur-fac"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "proposal start current: {started}");
    let prop_id = started["id"].as_str().unwrap();
    let etag = started["links"]["submit"]["ifMatch"].as_str().unwrap();
    let (s, submitted) = fixture
        .send_with_if_match(
            Method::POST,
            &format!("/v1/proposals/{prop_id}/submit?accessProfile=member"),
            &member,
            Some("prop-cur-sub"),
            Some(etag),
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "proposal submit current: {submitted}");
    let apply_etag = submitted["links"]["apply"]["ifMatch"].as_str().unwrap();
    let (s, applied) = fixture
        .send_with_if_match(
            Method::POST,
            &format!("/v1/proposals/{prop_id}/apply?accessProfile=member"),
            &member,
            Some("prop-cur-app"),
            Some(apply_etag),
            Some(json!({
                "submissionVersion": submitted["submissionVersion"],
                "effectDigest": submitted["effectDigest"],
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "proposal apply current: {applied}");

    for (org, label, key) in [
        (&org_expired, "prop-exp-fac", "prop-exp"),
        (&org_future, "prop-fut-fac", "prop-fut"),
    ] {
        let (s, draft) = fixture
            .send(
                Method::POST,
                "/v1/actions/propose-facility/proposals?accessProfile=member",
                &member,
                Some(key),
                Some(json!({"input": {"organization": org, "label": label}})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "draft start {label}: {draft}");
        let draft_id = draft["id"].as_str().unwrap();
        let draft_etag = draft["links"]["submit"]["ifMatch"].as_str().unwrap();
        let (s, b) = fixture
            .send_with_if_match(
                Method::POST,
                &format!("/v1/proposals/{draft_id}/submit?accessProfile=member"),
                &member,
                Some(&format!("{key}-sub")),
                Some(draft_etag),
                Some(json!({})),
            )
            .await;
        assert_eq!(
            s,
            StatusCode::PRECONDITION_FAILED,
            "proposal submit {label} must be refused, got {s}: {b}"
        );
    }

    fixture.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_membership_validity_overlap_conflicts_and_successive_windows_succeed() {
    let fixture = ValidityFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");

    let org_a = fixture.create_org(&steward, "Org A", "org-a").await;
    let org_b = fixture.create_org(&steward, "Org B", "org-b").await;

    // Base live window [2026-01-01, 2026-06-01).
    let (s, b) = fixture
        .create_membership(
            &steward,
            &org_a,
            "member-a",
            Some("2026-01-01T00:00:00Z"),
            Some("2026-06-01T00:00:00Z"),
            "w-1",
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");

    // Overlapping window [2026-05-01, 2026-12-01) -> 409 conflict.
    let (s, b) = fixture
        .create_membership(
            &steward,
            &org_a,
            "member-a",
            Some("2026-05-01T00:00:00Z"),
            Some("2026-12-01T00:00:00Z"),
            "w-overlap",
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "overlap must conflict: {b}");
    assert_eq!(b["code"], "mutation.conflict");

    // Inverted window [2026-08-01, 2026-07-01) -> 409 conflict (order check).
    let (s, b) = fixture
        .create_membership(
            &steward,
            &org_a,
            "member-a",
            Some("2026-08-01T00:00:00Z"),
            Some("2026-07-01T00:00:00Z"),
            "w-inverted",
        )
        .await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "inverted window must conflict: {b}"
    );

    // Successive staged window [2026-06-01, 2027-01-01) -> succeeds.
    let (s, b) = fixture
        .create_membership(
            &steward,
            &org_a,
            "member-a",
            Some("2026-06-01T00:00:00Z"),
            Some("2027-01-01T00:00:00Z"),
            "w-next",
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "successive window succeeds: {b}");

    // Past expired window [2025-01-01, 2026-01-01) -> succeeds.
    let (s, b) = fixture
        .create_membership(
            &steward,
            &org_a,
            "member-a",
            Some("2025-01-01T00:00:00Z"),
            Some("2026-01-01T00:00:00Z"),
            "w-prev",
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "prior window succeeds: {b}");

    // Empty (unbounded) windows keep uniqueness: second NULL-window active row conflicts.
    let (s, b) = fixture
        .create_membership(&steward, &org_b, "member-a", None, None, "u-1")
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, b) = fixture
        .create_membership(&steward, &org_b, "member-a", None, None, "u-2")
        .await;
    assert_eq!(
        s,
        StatusCode::CONFLICT,
        "duplicate empty window conflicts: {b}"
    );

    fixture.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_adding_validity_to_live_membership_source_matches_fresh_install() {
    let base_source = membership_fixture::source("facility");
    let base = membership_fixture::compile(&base_source).unwrap();
    assert!(!base.ddl().requires_btree_gist);

    let mut candidate_source = base_source.clone();
    candidate_source["recordTypes"]["membership"]["fields"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"id": "valid-from", "type": "timestamp", "classification": "internal"}),
            json!({"id": "valid-until", "type": "timestamp", "classification": "internal"}),
        ]);
    candidate_source["recordTypes"]["membership"]["membership"]["validity"] = json!({
        "from": "valid-from",
        "until": "valid-until"
    });
    let candidate = membership_fixture::compile(&candidate_source).unwrap();
    assert!(candidate.ddl().requires_btree_gist);

    let baseline = CompiledRegistryMigrationBaseline::from_compiled("prior", &base);
    let changes = compiled_registry_change_set_from_baseline(&baseline, &candidate, "prior");
    let plan = change_set_to_applicable_migration_plan(&changes).unwrap();

    let upgraded = TestDatabase::create(1).await;
    upgraded
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .unwrap();
    let (migration, task) = upgraded.connect_migration().await;
    install_compiled_schema(&migration, &base, &upgraded.runtime_role)
        .await
        .unwrap();
    // Insert one live organization and one live membership row before upgrade.
    let org_id = Uuid::new_v4();
    let mem_id = Uuid::new_v4();
    let org_table = &base.entities()["organization"].physical_table;
    let org_name_col = &base.entities()["organization"].fields["name"].physical_name;
    let mem = &base.entities()["membership"];
    let mem_table = &mem.physical_table;
    let key_col = &mem.fields["organization"].physical_name;
    let principal_col = &mem.fields["principal"].physical_name;
    let active_col = &mem.fields["active"].physical_name;
    upgraded
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{org_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{org_name_col}\")
                 VALUES ($1, 1, 'active', 'prior', 'Live Org')"
            ),
            &[&org_id],
        )
        .await
        .unwrap();
    upgraded
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{mem_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{key_col}\", \"{principal_col}\", \"{active_col}\")
                 VALUES ($1, 1, 'active', 'prior', $2, 'member-a', true)"
            ),
            &[&mem_id, &org_id],
        )
        .await
        .unwrap();

    for statement in &plan.statements {
        migration
            .batch_execute(&statement.sql)
            .await
            .unwrap_or_else(|error| panic!("migration statement {}: {error}", statement.id));
    }
    reconcile_compiled_runtime_acl_for_test(&migration, &candidate, &upgraded.runtime_role)
        .await
        .unwrap();

    // Existing row with empty (NULL) window keeps uniqueness against another empty-window active row.
    let duplicate = upgraded
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{mem_table}\" (record_id, record_revision, record_lifecycle, active_package_revision, \"{key_col}\", \"{principal_col}\", \"{active_col}\")
                 VALUES ($1, 1, 'active', 'prior', $2, 'member-a', true)"
            ),
            &[&Uuid::new_v4(), &org_id],
        )
        .await
        .unwrap_err();
    assert_eq!(duplicate.code(), Some(&SqlState::EXCLUSION_VIOLATION));

    let catalog = ExpectedManagedCatalog::compiled(&candidate);
    let upgraded_fp = managed_schema_fingerprint(&migration, &upgraded.runtime_role, &catalog)
        .await
        .unwrap();

    let fresh = TestDatabase::create(1).await;
    fresh
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .unwrap();
    let (fresh_migration, fresh_task) = fresh.connect_migration().await;
    install_compiled_schema(&fresh_migration, &candidate, &fresh.runtime_role)
        .await
        .unwrap();
    let fresh_fp = managed_schema_fingerprint(&fresh_migration, &fresh.runtime_role, &catalog)
        .await
        .unwrap();
    assert_eq!(upgraded_fp, fresh_fp);

    fresh_task.abort();
    fresh.cleanup().await;
    task.abort();
    upgraded.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_postgres_shortening_validity_until_waits_for_locked_write() {
    let fixture = ValidityFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");

    let org_id = fixture.create_org(&steward, "Lock Org", "lock-org").await;
    let (s, mem) = fixture
        .create_membership(
            &steward,
            &org_id,
            "member-a",
            Some("2020-01-01T00:00:00Z"),
            Some("2099-01-01T00:00:00Z"),
            "lock-mem",
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{mem}");
    let mem_uuid = Uuid::parse_str(mem["data"]["recordId"].as_str().unwrap()).unwrap();
    let org_uuid = Uuid::parse_str(&org_id).unwrap();

    let lock_fn = fixture
        .registry
        .ddl()
        .tables
        .iter()
        .find(|t| t.entity_id == "membership")
        .unwrap()
        .policies
        .iter()
        .find_map(|p| {
            let using = p.using_expression.as_deref()?;
            if using.contains("'member'") && p.name.starts_with("registry_membership_lock_") {
                p.name
                    .strip_prefix("registry_")
                    .and_then(|rest| rest.strip_suffix("_update"))
                    .map(str::to_owned)
            } else {
                None
            }
        })
        .expect("member lock function");
    let mem_entity = &fixture.registry.entities()["membership"];
    let mem_table = &mem_entity.physical_table;
    let until_col = &mem_entity.fields["valid-until"].physical_name;

    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut reader = pool.get_for_test().await.unwrap();
    let tx = reader.transaction().await.unwrap();
    tx.execute(
        "SELECT set_config('registry.principal', 'member-a', true),
                set_config('registry.access_profile', 'member', true)",
        &[],
    )
    .await
    .unwrap();
    let locked = tx
        .query_opt(
            &format!(
                "SELECT record_id, record_revision FROM registry_context.\"{lock_fn}\"($1) LIMIT 1"
            ),
            &[&org_uuid],
        )
        .await
        .unwrap();
    let row = locked.expect("in-window membership row is locked FOR SHARE");
    assert_eq!(row.get::<_, Uuid>(0), mem_uuid);
    assert_eq!(row.get::<_, i64>(1), 1);

    // A second connection attempting to shorten valid-until must wait on the FOR SHARE lock.
    let (mut updater, updater_task) = fixture.database.connect_admin().await;
    let update_tx = updater.transaction().await.unwrap();
    update_tx
        .execute("SELECT set_config('lock_timeout', '150ms', true)", &[])
        .await
        .unwrap();
    let blocked = update_tx
        .execute(
            &format!(
                "UPDATE registry_data.\"{mem_table}\"
                    SET \"{until_col}\" = '2021-01-01T00:00:00Z'::timestamptz
                  WHERE record_id = $1"
            ),
            &[&mem_uuid],
        )
        .await
        .unwrap_err();
    assert_eq!(
        blocked.code(),
        Some(&SqlState::LOCK_NOT_AVAILABLE),
        "shortening valid-until must wait on writer's FOR SHARE lock"
    );
    update_tx.rollback().await.unwrap();

    // Release the writer's lock; shortening valid-until now succeeds immediately.
    tx.commit().await.unwrap();
    let updated = updater
        .execute(
            &format!(
                "UPDATE registry_data.\"{mem_table}\"
                    SET \"{until_col}\" = '2021-01-01T00:00:00Z'::timestamptz
                  WHERE record_id = $1"
            ),
            &[&mem_uuid],
        )
        .await
        .unwrap();
    assert_eq!(updated, 1);

    // Once shortened past now(), the lock helper returns false (no row locked).
    let tx2 = reader.transaction().await.unwrap();
    tx2.execute(
        "SELECT set_config('registry.principal', 'member-a', true),
                set_config('registry.access_profile', 'member', true)",
        &[],
    )
    .await
    .unwrap();
    let after_expiry = tx2
        .query_opt(
            &format!(
                "SELECT record_id, record_revision FROM registry_context.\"{lock_fn}\"($1) LIMIT 1"
            ),
            &[&org_uuid],
        )
        .await
        .unwrap();
    assert!(after_expiry.is_none(), "expired row is not locked");
    tx2.rollback().await.unwrap();

    drop(reader);
    updater_task.abort();
    fixture.database.cleanup().await;
}
