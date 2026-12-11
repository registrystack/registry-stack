// SPDX-License-Identifier: Apache-2.0

use super::{membership_write_project, postgres_harness::TestDatabase, AlwaysReady};
use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use registry_breg::api::{authenticated_router, HttpService, ReadRuntimeIdentity};
use registry_breg::audit::test_support::{capturing, AuditCapture};
use registry_breg::auth::{AuthenticatorIssuer, AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::compiler::compile_project;
use registry_breg::cursor::CursorCodec;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresRevisionReadService,
    PostgresSnapshotReadService, RegistryLockKey, RegistryStateTestIdentity,
};
use registry_breg::{parse_project_json, CompileProfile};
use registry_platform_audit::AuditProfile;
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{
    ActorKind, ClaimNames, DeclaredKinds, JwksFetcher, JwksFetcherConfig,
};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const AUDIENCE: &str = "urn:breg:acting-for-test";
const TRUSTED_AGENT_ACTOR: &str = "00000000-0000-4000-8000-0000000000aa";

fn acting_for_project() -> Value {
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
    project["recordTypes"]["facility"]
        .as_object_mut()
        .unwrap()
        .remove("hooks");
    // Let member read facility revisions (with actingFor provenance) and snapshots.
    let member_records = project["accessProfiles"]["member"]["permissions"]["records"]
        .as_array_mut()
        .unwrap();
    let member_facility = &mut member_records[0];
    member_facility["operations"]
        .as_array_mut()
        .unwrap()
        .extend([json!("revisions"), json!("snapshot")]);
    member_facility["revisionAccess"] = json!(true);
    member_facility["provenanceFields"] = json!(["actingFor"]);
    // Ensure member can list proposals without duplicating existing operations.
    let proposal_ops = project["accessProfiles"]["member"]["permissions"]["proposals"][0]
        ["operations"]
        .as_array_mut()
        .unwrap();
    if !proposal_ops.iter().any(|op| op == "list") {
        proposal_ops.push(json!("list"));
    }
    // Add an observer-no-provenance profile that reads facility revisions WITHOUT actingFor provenance.
    project["accessProfiles"]["member-no-prov"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["membership:no-prov"],
        "permissions": {
            "records": [{
                "recordType": "facility",
                "operations": ["get", "revisions"],
                "revisionAccess": true,
                "rowBoundaries": [{"field": "organization", "membership": "membership"}],
                "readableFields": ["organization", "label"]
            }]
        }
    });
    // Add an agent profile (delegated token) using membership so we can test 400 acting-for-not-applicable on delegated tokens.
    project["accessProfiles"]["agent-member"] = json!({
        "principalClaim": "sub",
        "actorKind": "agent",
        "requiredScopes": ["agent:member"],
        "permissions": {
            "records": [{
                "recordType": "facility",
                "operations": ["get", "list"],
                "rowBoundaries": [{"field": "organization", "membership": "membership"}],
                "readableFields": ["organization", "label"]
            }]
        }
    });
    // Add a second party type (`region`) and membership source (`region-membership`),
    // plus a grant bounded by BOTH `membership` (organization) and `region-membership` (region),
    // so we can verify multi-key-type grants refuse `Registry-Acting-For` with 400.
    let primary_dataset = project["recordTypes"]["organization"]["primaryDataset"].clone();
    project["recordTypes"]["region"] = json!({
        "primaryDataset": primary_dataset,
        "route": "regions",
        "mutationMode": "mutable",
        "fields": [
            {"id": "name", "type": "string", "maximumLength": 80, "classification": "public", "required": true}
        ]
    });
    project["recordTypes"]["region-membership"] = json!({
        "primaryDataset": primary_dataset,
        "route": "region-memberships",
        "mutationMode": "mutable",
        "fields": [
            {"id": "region", "type": "reference", "target": "region", "classification": "internal", "required": true},
            {"id": "principal", "type": "string", "maximumLength": 120, "classification": "internal", "required": true},
            {"id": "active", "type": "boolean", "classification": "internal", "required": true}
        ],
        "membership": {
            "key": "region",
            "principal": "principal",
            "active": "active",
            "profiles": ["dual-key"]
        }
    });
    project["recordTypes"]["cross-site"] = json!({
        "primaryDataset": primary_dataset,
        "route": "cross-sites",
        "mutationMode": "mutable",
        "fields": [
            {"id": "organization", "type": "reference", "target": "organization", "classification": "internal", "required": true},
            {"id": "region", "type": "reference", "target": "region", "classification": "internal", "required": true},
            {"id": "label", "type": "string", "maximumLength": 80, "classification": "internal", "required": true}
        ]
    });
    project["accessProfiles"]["dual-key"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["dual:read"],
        "permissions": {
            "records": [{
                "recordType": "cross-site",
                "operations": ["get", "list"],
                "rowBoundaries": [
                    {"field": "organization", "membership": "membership"},
                    {"field": "region", "membership": "region-membership"}
                ],
                "readableFields": ["organization", "region", "label"]
            }]
        }
    });
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!("member-no-prov"),
            json!("agent-member"),
            json!("dual-key"),
        ]);
    // Let steward manage membership validity fields and read/create/patch memberships.
    let steward_membership = &mut project["accessProfiles"]["steward"]["permissions"]["records"][1];
    steward_membership["readableFields"]
        .as_array_mut()
        .unwrap()
        .extend([json!("valid-from"), json!("valid-until")]);
    steward_membership["writableFields"]
        .as_array_mut()
        .unwrap()
        .extend([json!("valid-from"), json!("valid-until")]);
    project
}

struct ActingForFixture {
    database: TestDatabase,
    app: axum::Router,
    idp: MockIdp,
    audit_capture: AuditCapture,
}

impl ActingForFixture {
    async fn create() -> Self {
        let project = acting_for_project();
        let bytes = serde_json::to_vec(&project).unwrap();
        let compiled = Arc::new(
            compile_project(
                &parse_project_json(&bytes).unwrap(),
                &[],
                CompileProfile::Production,
            )
            .expect("acting-for project compiles"),
        );
        let database = TestDatabase::create(4).await;
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("admin installs btree_gist");
        let (migration, task) = database.connect_migration().await;
        install_compiled_schema(&migration, &compiled, &database.runtime_role)
            .await
            .expect("schema installs");
        let expected = initialize_compiled_registry_state_for_test(
            &migration,
            &database.runtime_role,
            &compiled,
            RegistryStateTestIdentity {
                package_id: "acting-for-fixture",
                database_id: "db-acting-for",
                label: "acting-for-1",
            },
        )
        .await
        .expect("registry state initializes");
        task.abort();

        let idp = MockIdp::start().await;
        let mut verifier_config = oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()]);
        verifier_config.allowed_clients =
            vec!["test-client".to_owned(), "test-agent-client".to_owned()];
        let issuer = AuthenticatorIssuer::new(
            "primary",
            verifier_config,
            Arc::new(JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                JwksFetcherConfig::defaults(),
                FetchUrlPolicy::https_or_loopback(),
            )),
        )
        .with_declared_kinds(DeclaredKinds::Clients(std::collections::BTreeMap::from([
            ("test-client".to_owned(), ActorKind::Human),
            ("test-agent-client".to_owned(), ActorKind::Agent),
        ])));
        let authenticator = Arc::new(
            RegistryAuthenticator::with_issuers(
                &compiled,
                vec![issuer],
                AuthorityClaimConfig::new("sub", None).with_contextual_claims(
                    ClaimNames::default(),
                    std::collections::BTreeMap::from([(
                        "test-agent-client".to_owned(),
                        TRUSTED_AGENT_ACTOR.to_owned(),
                    )]),
                ),
            )
            .expect("authenticator builds"),
        );

        let pool = database
            .runtime_config
            .build_pool()
            .expect("runtime pool builds");
        let audit_profile =
            AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![0x5a; 32]))
                .expect("audit profile builds");
        let (audit, audit_capture) = capturing(audit_profile);
        let cursors = Arc::new(
            CursorCodec::new(Zeroizing::new(vec![0x7c; 32]), Duration::from_secs(300))
                .expect("cursor codec builds"),
        );
        let lock_key = RegistryLockKey::derive("acting-for-fixture").unwrap();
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
            "acting-for-fixture",
            lock_key,
            Duration::from_secs(5),
            audit,
        ));
        let service = Arc::new(
            HttpService::new(
                Arc::clone(&compiled),
                ReadRuntimeIdentity {
                    package_revision: expected.activation_id.clone(),
                    schema_fingerprint: expected.schema_fingerprint.clone(),
                },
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
            database,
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
            "azp": "test-client",
            "scope": scope,
            "client_id": "test-client",
            "exp": 4_102_444_800_i64,
            "iat": 1_700_000_000_i64
        }))
    }

    fn delegated_token(&self, subject: &str, actor: &str, scope: &str) -> String {
        self.idp.mint_token(json!({
            "iss": self.idp.issuer(),
            "aud": AUDIENCE,
            "sub": subject,
            "azp": "test-agent-client",
            "act": {"sub": actor},
            "scope": scope,
            "client_id": "test-agent-client",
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
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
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
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::from(body_bytes)).unwrap())
            .await
            .unwrap();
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

    async fn create_org(&self, steward: &str, name: &str, key: &str) -> String {
        self.create_org_with_owner(steward, name, None, key).await
    }

    async fn create_org_with_owner(
        &self,
        steward: &str,
        name: &str,
        owner: Option<&str>,
        key: &str,
    ) -> String {
        let mut data = json!({"name": name});
        if let Some(owner) = owner {
            data["owner"] = json!(owner);
        }
        let (status, _, body) = self
            .send(
                Method::POST,
                "/v1/records/organizations?accessProfile=steward",
                steward,
                &[("idempotency-key", key)],
                Some(json!({"data": data})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["data"]["recordId"].as_str().unwrap().to_owned()
    }

    async fn create_membership(
        &self,
        steward: &str,
        org_id: &str,
        principal: &str,
        active: bool,
        valid_from: Option<&str>,
        valid_until: Option<&str>,
        key: &str,
    ) -> (String, String) {
        let mut data = json!({
            "organization": org_id,
            "principal": principal,
            "active": active,
        });
        if let Some(from) = valid_from {
            data["validFrom"] = json!(from);
        }
        if let Some(until) = valid_until {
            data["validUntil"] = json!(until);
        }
        let (status, headers, body) = self
            .send(
                Method::POST,
                "/v1/records/memberships?accessProfile=steward",
                steward,
                &[("idempotency-key", key)],
                Some(json!({"data": data})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        (
            body["data"]["recordId"].as_str().unwrap().to_owned(),
            headers.get("etag").unwrap().to_str().unwrap().to_owned(),
        )
    }
}

#[tokio::test]
async fn real_postgres_acting_for_narrows_reads_writes_snapshots_revisions_and_forbids_forged_context(
) {
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-dual", "membership:use membership:no-prov");

    let org1 = fixture.create_org(&steward, "Org One", "org-1").await;
    let org2 = fixture.create_org(&steward, "Org Two", "org-2").await;
    fixture
        .create_membership(
            &steward,
            &org1,
            "member-dual",
            true,
            Some("2020-01-01T00:00:00Z"),
            Some("2099-01-01T00:00:00Z"),
            "mem-1",
        )
        .await;
    fixture
        .create_membership(&steward, &org2, "member-dual", true, None, None, "mem-2")
        .await;

    // Create one facility in Org 1 (with acting-for: org1) and one in Org 2 (with acting-for: org2).
    let (s, h1, f1) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[("idempotency-key", "fac-1"), ("registry-acting-for", &org1)],
            Some(json!({"data": {"organization": org1, "label": "Clinic A"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{f1}");
    let f1_id = f1["data"]["recordId"].as_str().unwrap().to_owned();
    let f1_etag = h1.get("etag").unwrap().to_str().unwrap().to_owned();

    let (s, h2, f2) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[("idempotency-key", "fac-2"), ("registry-acting-for", &org2)],
            Some(json!({"data": {"organization": org2, "label": "Clinic B"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{f2}");
    let f2_id = f2["data"]["recordId"].as_str().unwrap().to_owned();
    let f2_etag = h2.get("etag").unwrap().to_str().unwrap().to_owned();

    // Without Registry-Acting-For, list returns both facilities.
    let (s, _, list_all) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{list_all}");
    assert_eq!(list_all["items"].as_array().unwrap().len(), 2);

    // With Registry-Acting-For: org1, list returns ONLY Org 1's facility.
    let (s, _, list_org1) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{list_org1}");
    let items = list_org1["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{list_org1}");
    assert_eq!(items[0]["recordId"], f1_id);

    // Direct GET for Org 1 succeeds; GET for Org 2 under acting-for=org1 gives today's 404 (caller holds org1).
    let (s, _, _) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{f1_id}?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, not_found) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{f2_id}?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{not_found}");

    // Writing for Org 2 while acting-for=org1 is refused with 403 write.outside-boundary.
    let (s, _, bad_create) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "fac-cross"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({"data": {"organization": org2, "label": "Wrong Org"}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{bad_create}");
    assert_eq!(bad_create["code"], "write.outside-boundary");

    // Patching Org 2's facility while acting-for=org1 gives today's 412 precondition.failed.
    let (s, _, bad_patch) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/facilities/{f2_id}?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "patch-cross"),
                ("if-match", &f2_etag),
                ("content-type", "application/json-patch+json"),
                ("registry-acting-for", &org1),
            ],
            Some(json!([{"op": "replace", "path": "/data/label", "value": "Hijacked"}])),
        )
        .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{bad_patch}");

    // Patching Org 1's facility while acting-for=org1 succeeds.
    let (s, _, ok_patch) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/facilities/{f1_id}?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "patch-ok"),
                ("if-match", &f1_etag),
                ("content-type", "application/json-patch+json"),
                ("registry-acting-for", &org1),
            ],
            Some(json!([{"op": "replace", "path": "/data/label", "value": "Clinic A Updated"}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{ok_patch}");

    // Snapshot read narrowed by Registry-Acting-For: org1 returns only Org 1's facility.
    let (s, _, snap) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities:snapshot?accessProfile=member",
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{snap}");
    let snap_items = snap["items"].as_array().unwrap();
    assert_eq!(snap_items.len(), 1, "{snap}");
    assert_eq!(snap_items[0]["recordId"], f1_id);

    // Revision history under `member` (which declares provenanceFields: ["actingFor"])
    // exposes `changeContext.actingFor` = org1 (the party), NEVER the actor (`member-dual`).
    let (s, _, revs) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{f1_id}/revisions?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revs}");
    let rev_items = revs["items"].as_array().unwrap();
    assert_eq!(rev_items.len(), 2, "{revs}");
    for item in rev_items {
        assert_eq!(item["changeContext"]["actingFor"], org1, "{item}");
    }
    assert!(
        !revs.to_string().contains("member-dual"),
        "history must show the party, never the actor: {revs}"
    );

    // Under `member-no-prov` (no `actingFor` in provenanceFields), `changeContext` does NOT expose `actingFor`.
    let (s, _, revs_no_prov) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{f1_id}/revisions?accessProfile=member-no-prov"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revs_no_prov}");
    for item in revs_no_prov["items"].as_array().unwrap() {
        assert!(
            item.get("changeContext")
                .and_then(|cc| cc.get("actingFor"))
                .is_none(),
            "profile without actingFor provenance must not expose actingFor: {item}"
        );
    }

    // Batch write cannot forge `changeContext.actingFor`.
    let (s, _, forged) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities:batch?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "batch-forge"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({
                "changeContext": {"actingFor": org2},
                "items": [{"operation": "create", "data": {"organization": org1, "label": "Forged"}}]
            })),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{forged}");
    assert_eq!(forged["code"], "request.invalid");

    // Legitimate batch write under acting-for=org1 commits cleanly.
    let (s, _, batch_ok) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities:batch?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "batch-ok"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({
                "items": [{"operation": "create", "data": {"organization": org1, "label": "Batch Clinic"}}]
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{batch_ok}");

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_refusals_cursor_idempotency_and_revocation() {
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-check", "membership:use dual:read");
    let delegated = fixture.delegated_token("member-check", TRUSTED_AGENT_ACTOR, "agent:member");

    let org1 = fixture.create_org(&steward, "Org 1", "r-org-1").await;
    let org2 = fixture.create_org(&steward, "Org 2", "r-org-2").await;
    let org3 = fixture.create_org(&steward, "Org 3", "r-org-3").await;
    let org_expired = fixture.create_org(&steward, "Org Exp", "r-org-exp").await;
    let org_future = fixture.create_org(&steward, "Org Fut", "r-org-fut").await;

    let (mem1_id, mem1_etag) = fixture
        .create_membership(&steward, &org1, "member-check", true, None, None, "r-mem-1")
        .await;
    fixture
        .create_membership(&steward, &org2, "member-check", true, None, None, "r-mem-2")
        .await;
    fixture
        .create_membership(
            &steward,
            &org_expired,
            "member-check",
            true,
            Some("2020-01-01T00:00:00Z"),
            Some("2021-01-01T00:00:00Z"),
            "r-mem-exp",
        )
        .await;
    fixture
        .create_membership(
            &steward,
            &org_future,
            "member-check",
            true,
            Some("2090-01-01T00:00:00Z"),
            Some("2099-01-01T00:00:00Z"),
            "r-mem-fut",
        )
        .await;

    // 1. Invalid header values -> 400 request.acting-for-invalid.
    let upper = org1.to_uppercase();
    for bad in ["", "not-a-uuid", upper.as_str()] {
        let (s, _, body) = fixture
            .send(
                Method::GET,
                "/v1/records/facilities?accessProfile=member",
                &member,
                &[("registry-acting-for", bad)],
                None,
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "bad={bad}: {body}");
        assert_eq!(body["code"], "request.acting-for-invalid", "{body}");
    }
    // Repeated Registry-Acting-For header -> 400 request.acting-for-invalid.
    let (s, _, body) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[
                ("registry-acting-for", &org1),
                ("registry-acting-for", &org2),
            ],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "request.acting-for-invalid");

    // 2. Not applicable -> 400 request.acting-for-not-applicable.
    // (a) Grant with no membership boundary (`steward` on organizations).
    let (s, _, body) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/organizations/{org1}?accessProfile=steward"),
            &steward,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "request.acting-for-not-applicable");

    // (b) Delegated token (`act` claim) even on membership-bounded grant.
    let (s, _, body) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities?accessProfile=agent-member",
            &delegated,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "request.acting-for-not-applicable");

    // (c) Grant with two membership boundaries pointing at two different key Record types.
    let (s, _, body) = fixture
        .send(
            Method::GET,
            "/v1/records/cross-sites?accessProfile=dual-key",
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "request.acting-for-not-applicable");

    // 3. Unheld, unknown, expired, or future party -> 403 acting-for.not-held.
    let unknown = Uuid::new_v4().to_string();
    for unheld in [&org3, &unknown, &org_expired, &org_future] {
        let (s, _, body) = fixture
            .send(
                Method::GET,
                "/v1/records/facilities?accessProfile=member",
                &member,
                &[("registry-acting-for", unheld)],
                None,
            )
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "unheld={unheld}: {body}");
        assert_eq!(body["code"], "acting-for.not-held", "{body}");
    }

    // 4. Cursor binding across parties.
    for i in 1..=2 {
        let (s, _, body) = fixture
            .send(
                Method::POST,
                "/v1/records/facilities?accessProfile=member",
                &member,
                &[
                    ("idempotency-key", &format!("cursor-fac-{i}")),
                    ("registry-acting-for", &org1),
                ],
                Some(json!({"data": {"organization": org1, "label": format!("Page Item {i}")}})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
    }
    let (s, _, page1) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities?accessProfile=member&limit=1",
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{page1}");
    let cursor = page1["pageInfo"]["nextCursor"].as_str().unwrap().to_owned();
    // Replaying cursor under Org 2 -> 400 query.invalid.
    let (s, _, wrong_party) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities?accessProfile=member&cursor={cursor}"),
            &member,
            &[("registry-acting-for", &org2)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{wrong_party}");
    assert_eq!(wrong_party["code"], "query.cursor-invalid");
    // Replaying cursor without header -> 400 query.cursor-invalid.
    let (s, _, no_party) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities?accessProfile=member&cursor={cursor}"),
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{no_party}");
    assert_eq!(no_party["code"], "query.cursor-invalid");
    // Replaying cursor under Org 1 -> 200 OK.
    let (s, _, page2) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities?accessProfile=member&cursor={cursor}"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{page2}");
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);

    // 5. Idempotency binding across parties.
    let (s, _, first_write) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "shared-idem-key"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({"data": {"organization": org1, "label": "Idem One"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{first_write}");
    // Reusing same key with Org 2 -> 409 idempotency.key-reused.
    let (s, _, conflict) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "shared-idem-key"),
                ("registry-acting-for", &org2),
            ],
            Some(json!({"data": {"organization": org1, "label": "Idem One"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["code"], "idempotency.key-reused");
    // Replaying same key with Org 1 succeeds.
    let (s, _, replay) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "shared-idem-key"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({"data": {"organization": org1, "label": "Idem One"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{replay}");
    assert_eq!(replay["data"]["recordId"], first_write["data"]["recordId"]);

    // 6. Revocation takes effect on the next request (including idempotency replay).
    let (s, _, revoked) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/memberships/{mem1_id}?accessProfile=steward"),
            &steward,
            &[
                ("idempotency-key", "revoke-mem1"),
                ("if-match", &mem1_etag),
                ("content-type", "application/json-patch+json"),
            ],
            Some(json!([{"op": "replace", "path": "/data/active", "value": false}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revoked}");

    let (s, _, after_revoke) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{after_revoke}");
    assert_eq!(after_revoke["code"], "acting-for.not-held");

    let (s, _, replay_after_revoke) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "shared-idem-key"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({"data": {"organization": org1, "label": "Idem One"}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{replay_after_revoke}");
    assert_eq!(replay_after_revoke["code"], "acting-for.not-held");

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_actions_proposals_etag_and_audit() {
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-act", "membership:use");

    let org1 = fixture
        .create_org_with_owner(&steward, "Act Org 1", Some("member-act"), "a-org-1")
        .await;
    let org2 = fixture
        .create_org_with_owner(&steward, "Act Org 2", Some("member-act"), "a-org-2")
        .await;
    let org3 = fixture
        .create_org_with_owner(&steward, "Act Org 3", Some("member-act"), "a-org-3")
        .await;
    let (mem1_id, _) = fixture
        .create_membership(&steward, &org1, "member-act", true, None, None, "a-mem-1")
        .await;
    fixture
        .create_membership(&steward, &org2, "member-act", true, None, None, "a-mem-2")
        .await;

    // 1. Immediate Action invoked with Registry-Acting-For: org1 -> receipt includes actingFor.
    let (s, _, receipt) = fixture
        .send(
            Method::POST,
            "/v1/actions/register-facility?accessProfile=member",
            &member,
            &[("idempotency-key", "act-1"), ("registry-acting-for", &org1)],
            Some(json!({"input": {"organization": org1, "label": "Action Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["actingFor"], org1);

    // Immediate Action for Org 2 while acting-for=org1 -> refused (412 precondition.failed).
    let (s, _, cross_act) = fixture
        .send(
            Method::POST,
            "/v1/actions/register-facility?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "act-cross"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({"input": {"organization": org2, "label": "Cross Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{cross_act}");

    // Immediate Action for unheld Org 3 -> 403 acting-for.not-held.
    let (s, _, unheld_act) = fixture
        .send(
            Method::POST,
            "/v1/actions/register-facility?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "act-unheld"),
                ("registry-acting-for", &org3),
            ],
            Some(json!({"input": {"organization": org3, "label": "Unheld Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{unheld_act}");
    assert_eq!(unheld_act["code"], "acting-for.not-held");

    // 2. Proposal Start, Get, List, ETag binding, Submit, Apply with Registry-Acting-For: org1.
    let (s, prop_headers, prop1) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "prop-start-1"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({"input": {"organization": org1, "label": "Proposed Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{prop1}");
    assert_eq!(prop1["actingFor"], org1);
    let prop1_id = prop1["id"].as_str().unwrap().to_owned();
    let prop1_etag = prop_headers
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // Start a second Proposal for Org 2 so we can verify Proposal List narrowing.
    let (s, _, prop2) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "prop-start-2"),
                ("registry-acting-for", &org2),
            ],
            Some(json!({"input": {"organization": org2, "label": "Org 2 Proposal"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{prop2}");

    // Proposal Get under acting-for=org1 returns actingFor; under acting-for=org2 conceals (404).
    let (s, _, got_prop) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{prop1_id}?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{got_prop}");
    assert_eq!(got_prop["actingFor"], org1);

    let (s, _, hidden_prop) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{prop1_id}?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org2)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{hidden_prop}");

    // Proposal List narrowed by acting-for=org1 lists ONLY prop1.
    let (s, _, prop_list) = fixture
        .send(
            Method::GET,
            "/v1/proposals?accessProfile=member",
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{prop_list}");
    let prop_items = prop_list["items"].as_array().unwrap();
    assert_eq!(prop_items.len(), 1, "{prop_list}");
    assert_eq!(prop_items[0]["id"], prop1_id);
    assert_eq!(prop_items[0]["actingFor"], org1);

    // Proposal ETag from acting-for=org1 sent WITHOUT acting-for fails If-Match (412).
    let (s, _, bad_etag) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{prop1_id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "prop-submit-bad-etag"),
                ("if-match", &prop1_etag),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{bad_etag}");

    // Submit and Apply under acting-for=org1 succeed, and committed Record revision has changeContext.actingFor == org1.
    let (s, submit_headers, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{prop1_id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "prop-submit-ok"),
                ("if-match", &prop1_etag),
                ("registry-acting-for", &org1),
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
    let effect_digest = submitted["effectDigest"].as_str().unwrap().to_owned();
    let submission_version = submitted["submissionVersion"].as_u64().unwrap();

    let (s, _, applied) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{prop1_id}/apply?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "prop-apply-ok"),
                ("if-match", &submit_etag),
                ("registry-acting-for", &org1),
            ],
            Some(json!({
                "submissionVersion": submission_version,
                "effectDigest": effect_digest
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{applied}");
    let created_facility_id = applied["application"]["resultLinks"][0]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (s, _, revs) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{created_facility_id}/revisions?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revs}");
    assert_eq!(revs["items"][0]["changeContext"]["actingFor"], org1);

    // 3. Audit assertions: actingForReference on attempt/refusal/terminal,
    //    memberships on committed writes, NEVER on refusals, NEVER raw UUIDs!
    let entries = fixture.audit_capture.entries();
    let mut saw_acting_for_attempt = false;
    let mut saw_acting_for_refusal = false;
    let mut saw_action_memberships = false;
    let mut saw_proposal_apply_memberships = false;
    for entry in &entries {
        let serialized = entry.to_string();
        assert!(
            !serialized.contains(&org1),
            "raw acting-for UUID must never appear in audit: {entry}"
        );
        assert!(
            !serialized.contains(&mem1_id),
            "raw membership record UUID must never appear in audit: {entry}"
        );
        let record = &entry["record"];
        let phase = record["phase"].as_str().unwrap_or("");
        let outcome = record["outcome"].as_str().unwrap_or("");
        let op = record["operationId"].as_str().unwrap_or("");
        if phase == "attempt" && record.get("actingForReference").is_some() {
            saw_acting_for_attempt = true;
        }
        if (phase == "refusal" || outcome == "refused")
            && record.get("actingForReference").is_some()
        {
            saw_acting_for_refusal = true;
        }
        if phase == "refusal" || outcome == "refused" {
            assert!(
                record.get("memberships").is_none(),
                "refusal audit entry must never emit memberships: {entry}"
            );
        }
        if phase == "terminal" && outcome == "committed" && op == "actions.register-facility.invoke"
        {
            let memberships = record["memberships"]
                .as_array()
                .expect("committed membership action audit carries memberships");
            assert_eq!(memberships.len(), 1, "{entry}");
            assert_eq!(memberships[0]["recordType"], "membership");
            assert_eq!(memberships[0]["recordRevision"], 1);
            assert!(memberships[0]["recordReference"]
                .as_str()
                .is_some_and(|s| s.starts_with("hmac-sha256:")));
            assert!(record["actingForReference"]
                .as_str()
                .is_some_and(|s| s.starts_with("hmac-sha256:")));
            saw_action_memberships = true;
        }
        if phase == "terminal" && outcome == "committed" && op == "proposals.propose-facility.apply"
        {
            let memberships = record["memberships"]
                .as_array()
                .expect("committed proposal apply audit carries memberships");
            assert_eq!(memberships.len(), 1, "{entry}");
            assert_eq!(memberships[0]["recordType"], "membership");
            assert_eq!(memberships[0]["recordRevision"], 1);
            saw_proposal_apply_memberships = true;
        }
    }
    assert!(
        saw_acting_for_attempt,
        "missing attempt with actingForReference"
    );
    assert!(
        saw_acting_for_refusal,
        "missing refusal with actingForReference"
    );
    assert!(
        saw_action_memberships,
        "missing committed action memberships audit"
    );
    assert!(
        saw_proposal_apply_memberships,
        "missing committed proposal apply memberships audit"
    );

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_parties_endpoint_lists_active_in_window_parties_and_paginates() {
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-list", "membership:use");
    let other_member = fixture.token("member-nobody", "membership:use");
    let delegated = fixture.delegated_token("member-list", TRUSTED_AGENT_ACTOR, "agent:member");

    let org_windowed = fixture.create_org(&steward, "Windowed", "p-org-1").await;
    let org_open = fixture.create_org(&steward, "Open", "p-org-2").await;
    let org_expired = fixture.create_org(&steward, "Expired", "p-org-3").await;
    let org_future = fixture.create_org(&steward, "Future", "p-org-4").await;
    let org_inactive = fixture.create_org(&steward, "Inactive", "p-org-5").await;

    fixture
        .create_membership(
            &steward,
            &org_windowed,
            "member-list",
            true,
            Some("2020-01-01T00:00:00Z"),
            Some("2099-01-01T00:00:00Z"),
            "p-mem-1",
        )
        .await;
    fixture
        .create_membership(
            &steward,
            &org_open,
            "member-list",
            true,
            None,
            None,
            "p-mem-2",
        )
        .await;
    fixture
        .create_membership(
            &steward,
            &org_expired,
            "member-list",
            true,
            Some("2020-01-01T00:00:00Z"),
            Some("2021-01-01T00:00:00Z"),
            "p-mem-3",
        )
        .await;
    fixture
        .create_membership(
            &steward,
            &org_future,
            "member-list",
            true,
            Some("2090-01-01T00:00:00Z"),
            Some("2099-01-01T00:00:00Z"),
            "p-mem-4",
        )
        .await;
    fixture
        .create_membership(
            &steward,
            &org_inactive,
            "member-list",
            false,
            None,
            None,
            "p-mem-5",
        )
        .await;

    // 1. Lists ONLY active in-window parties, no display labels, omits unset validFrom/validUntil.
    let (s, _, all) = fixture
        .send(Method::GET, "/v1/acting-for/parties", &member, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{all}");
    assert_eq!(all["pageInfo"]["hasMore"], false);
    assert!(all["pageInfo"]["nextCursor"].is_null());
    let parties = all["parties"].as_array().unwrap();
    assert_eq!(parties.len(), 2, "{all}");
    let raw_all = all.to_string();
    assert!(!raw_all.contains("Windowed"), "no display label: {all}");
    assert!(!raw_all.contains(&org_expired), "expired omitted: {all}");
    assert!(!raw_all.contains(&org_future), "future omitted: {all}");
    assert!(!raw_all.contains(&org_inactive), "inactive omitted: {all}");

    let windowed_entry = parties
        .iter()
        .find(|p| p["party"] == org_windowed)
        .expect("windowed party listed");
    assert_eq!(windowed_entry["recordType"], "organization");
    assert_eq!(windowed_entry["sources"][0]["recordType"], "membership");
    assert_eq!(
        windowed_entry["sources"][0]["profiles"],
        json!(["limited", "member", "observer"])
    );
    assert_eq!(
        windowed_entry["sources"][0]["validFrom"],
        "2020-01-01T00:00:00Z"
    );
    assert_eq!(
        windowed_entry["sources"][0]["validUntil"],
        "2099-01-01T00:00:00Z"
    );

    let open_entry = parties
        .iter()
        .find(|p| p["party"] == org_open)
        .expect("open party listed");
    assert!(open_entry["sources"][0].get("validFrom").is_none());
    assert!(open_entry["sources"][0].get("validUntil").is_none());

    // 2. Pagination with limit=1 + cursor stability + cross-principal cursor refusal.
    let (s, _, p1) = fixture
        .send(
            Method::GET,
            "/v1/acting-for/parties?limit=1",
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{p1}");
    assert_eq!(p1["parties"].as_array().unwrap().len(), 1);
    assert_eq!(p1["pageInfo"]["hasMore"], true);
    let cursor = p1["pageInfo"]["nextCursor"].as_str().unwrap().to_owned();

    let (s, _, p2) = fixture
        .send(
            Method::GET,
            &format!("/v1/acting-for/parties?limit=1&cursor={cursor}"),
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{p2}");
    assert_eq!(p2["parties"].as_array().unwrap().len(), 1);
    assert_eq!(p2["pageInfo"]["hasMore"], false);
    assert!(p2["pageInfo"]["nextCursor"].is_null());
    assert_ne!(p1["parties"][0]["party"], p2["parties"][0]["party"]);

    // Replaying member-list's cursor as member-nobody -> 400 query.cursor-invalid.
    let (s, _, cross_cursor) = fixture
        .send(
            Method::GET,
            &format!("/v1/acting-for/parties?limit=1&cursor={cursor}"),
            &other_member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{cross_cursor}");
    assert_eq!(cross_cursor["code"], "query.cursor-invalid");

    // 3. Caller with no active memberships gets empty list.
    let (s, _, empty) = fixture
        .send(
            Method::GET,
            "/v1/acting-for/parties",
            &other_member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{empty}");
    assert_eq!(empty["parties"], json!([]));
    assert_eq!(empty["pageInfo"]["hasMore"], false);
    assert!(empty["pageInfo"]["nextCursor"].is_null());

    // 4. Sending Registry-Acting-For on /v1/acting-for/parties is refused.
    let (s, _, bad_hdr) = fixture
        .send(
            Method::GET,
            "/v1/acting-for/parties",
            &member,
            &[("registry-acting-for", "not-a-uuid")],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{bad_hdr}");
    assert_eq!(bad_hdr["code"], "request.acting-for-invalid");

    let (s, _, not_app) = fixture
        .send(
            Method::GET,
            "/v1/acting-for/parties",
            &member,
            &[("registry-acting-for", &org_windowed)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{not_app}");
    assert_eq!(not_app["code"], "request.acting-for-not-applicable");

    // 5. Delegated token -> 403 profile.not-authorized.
    let (s, _, del_refused) = fixture
        .send(Method::GET, "/v1/acting-for/parties", &delegated, &[], None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{del_refused}");
    assert_eq!(del_refused["code"], "profile.not-authorized");

    // 6. Audit capture recorded attempt + terminal (returned & empty) + refusals.
    let entries = fixture.audit_capture.entries();
    assert!(entries.iter().any(|e| {
        e["record"]["operationId"] == "acting-for.parties.list"
            && e["record"]["phase"] == "terminal"
            && e["record"]["outcome"] == "returned"
            && e["record"]["resultCount"] == 2
    }));
    assert!(entries.iter().any(|e| {
        e["record"]["operationId"] == "acting-for.parties.list"
            && e["record"]["phase"] == "terminal"
            && e["record"]["outcome"] == "empty"
            && e["record"]["resultCount"] == 0
    }));

    fixture.database.cleanup().await;
}
