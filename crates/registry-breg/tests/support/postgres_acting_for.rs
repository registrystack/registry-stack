// SPDX-License-Identifier: Apache-2.0

#[path = "acting_for_echo.rs"]
mod acting_for_echo;

use super::{membership_write_project, postgres_harness::TestDatabase, AlwaysReady};
use acting_for_echo::send_and_check_echo;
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
use uuid::Uuid;
use zeroize::Zeroizing;

const AUDIENCE: &str = "urn:breg:acting-for-test";
const TRUSTED_AGENT_ACTOR: &str = "00000000-0000-4000-8000-0000000000aa";

fn acting_for_project() -> Value {
    let mut project = membership_write_project::proposal_project();
    let permissions = &mut project["accessProfiles"]["member"]["permissions"];
    for kind in ["actions", "proposals"] {
        for grant in permissions[kind].as_array_mut().unwrap() {
            for target in grant["targets"].as_array_mut().unwrap() {
                if target["recordType"] == "organization" {
                    target["rowBoundaries"] = json!([{"field": "id", "membership": "membership"}]);
                }
            }
        }
    }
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
    // Ensure facility supports batch & ingestion runs, and member + steward can run them.
    if project["recordTypes"]["facility"].get("batch").is_none() {
        project["recordTypes"]["facility"]["batch"] =
            json!({"maximumItems": 10, "maximumBytes": 65536});
    }
    let member_records = project["accessProfiles"]["member"]["permissions"]["records"]
        .as_array_mut()
        .unwrap();
    let member_facility = &mut member_records[0];
    let member_ops = member_facility["operations"].as_array_mut().unwrap();
    for op in ["revisions", "snapshot", "batch"] {
        if !member_ops.iter().any(|existing| existing == op) {
            member_ops.push(json!(op));
        }
    }
    member_facility["revisionAccess"] = json!(true);
    member_facility["provenanceFields"] = json!(["actingFor"]);
    let steward_facility = project["accessProfiles"]["steward"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["recordType"] == "facility")
        .expect("steward facility grant");
    let steward_ops = steward_facility["operations"].as_array_mut().unwrap();
    if !steward_ops.iter().any(|existing| existing == "batch") {
        steward_ops.push(json!("batch"));
    }
    // Enable Proposal messages, optional attachment slot, and review-status on propose-facility.
    project["actions"]["propose-facility"]["execution"]["proposal"]["messages"] =
        json!({"maximumCount": 4});
    project["actions"]["propose-facility"]["execution"]["proposal"]["attachments"] = json!([{
        "id": "support",
        "required": false,
        "maximumBytes": 4096,
        "contentTypes": ["text/plain"],
        "classification": "restricted"
    }]);
    let proposal_grant = &mut project["accessProfiles"]["member"]["permissions"]["proposals"][0];
    let proposal_ops = proposal_grant["operations"].as_array_mut().unwrap();
    for op in ["list", "edit", "message", "get-review-status"] {
        if !proposal_ops.iter().any(|existing| existing == op) {
            proposal_ops.push(json!(op));
        }
    }
    proposal_grant["readableAttachments"] = json!(["support"]);
    proposal_grant["writableAttachments"] = json!(["support"]);
    // Also grant steward non-membership get-review-status on propose-facility so we can
    // verify non-membership review-status refuses Registry-Acting-For with 400.
    project["accessProfiles"]["steward"]["permissions"]["proposals"] = json!([{
        "action": "propose-facility",
        "operations": ["get", "get-review-status"],
        "targets": [
            {"recordType": "organization", "rowBoundaries": "unrestricted"},
            {"recordType": "facility", "rowBoundaries": "unrestricted"}
        ]
    }]);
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
    // Add a task-grant-requiring membership source and an accessRequirements-gated
    // membership source to verify GET /v1/acting-for/parties omits both when the
    // caller lacks the task grant or required scope.
    let primary_dataset = project["recordTypes"]["organization"]["primaryDataset"].clone();
    project["recordTypes"]["task-gated-membership"] = json!({
        "primaryDataset": primary_dataset,
        "route": "task-gated-memberships",
        "mutationMode": "mutable",
        "fields": [
            {"id": "organization", "type": "reference", "target": "organization", "classification": "internal", "required": true},
            {"id": "principal", "type": "string", "maximumLength": 120, "classification": "internal", "required": true},
            {"id": "active", "type": "boolean", "classification": "internal", "required": true}
        ],
        "membership": {
            "key": "organization",
            "principal": "principal",
            "active": "active",
            "profiles": ["task-gated-member"]
        }
    });
    project["recordTypes"]["scoped-membership"] = json!({
        "primaryDataset": primary_dataset,
        "route": "scoped-memberships",
        "mutationMode": "mutable",
        "accessRequirements": {
            "requiredScopes": ["scoped:extra"]
        },
        "fields": [
            {"id": "organization", "type": "reference", "target": "organization", "classification": "internal", "required": true},
            {"id": "principal", "type": "string", "maximumLength": 120, "classification": "internal", "required": true},
            {"id": "active", "type": "boolean", "classification": "internal", "required": true}
        ],
        "membership": {
            "key": "organization",
            "principal": "principal",
            "active": "active",
            "profiles": ["scoped-member"]
        }
    });
    project["accessProfiles"]["task-gated-member"] = json!({
        "principalClaim": "sub",
        "actorKind": "agent",
        "requesterClients": ["test-agent-client"],
        "requiredScopes": ["membership:use"],
        "requiredPurposes": ["review"],
        "taskGrant": {"sourceIssuer": "https://casework.example.test"},
        "permissions": {
            "records": [{
                "recordType": "facility",
                "operations": ["get"],
                "rowBoundaries": [{"field": "organization", "membership": "task-gated-membership"}],
                "readableFields": ["organization", "label"]
            }]
        }
    });
    project["accessProfiles"]["scoped-member"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["membership:use", "scoped:extra"],
        "permissions": {
            "records": [{
                "recordType": "facility",
                "operations": ["get"],
                "rowBoundaries": [{"field": "organization", "membership": "scoped-membership"}],
                "readableFields": ["organization", "label"]
            }]
        }
    });
    project["accessProfiles"]["scoped-admin"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["records:manage", "scoped:extra"],
        "permissions": {
            "records": [
                {
                    "recordType": "organization",
                    "rowBoundaries": "unrestricted",
                    "operations": ["get"],
                    "readableFields": ["name"]
                },
                {
                    "recordType": "task-gated-membership",
                    "rowBoundaries": "unrestricted",
                    "operations": ["create", "get", "list"],
                    "readableFields": ["organization", "principal", "active"],
                    "writableFields": ["organization", "principal", "active"]
                },
                {
                    "recordType": "scoped-membership",
                    "rowBoundaries": "unrestricted",
                    "operations": ["create", "get", "list"],
                    "readableFields": ["organization", "principal", "active"],
                    "writableFields": ["organization", "principal", "active"]
                }
            ]
        }
    });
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
    expected: registry_breg::postgres::ExpectedRegistryIdentity,
    app: axum::Router,
    idp: MockIdp,
    audit_capture: AuditCapture,
    mutations: Arc<PostgresRecordMutationService>,
}

impl ActingForFixture {
    async fn create() -> Self {
        Self::create_with(acting_for_project()).await
    }

    async fn create_with(project: Value) -> Self {
        let compiled = Self::compile(&project);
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
        Self::serve(database, expected, compiled, idp)
    }

    fn compile(project: &Value) -> Arc<registry_breg::CompiledRegistry> {
        Arc::new(
            compile_project(
                &parse_project_json(&serde_json::to_vec(project).unwrap()).unwrap(),
                &[],
                CompileProfile::Production,
            )
            .expect("acting-for project compiles"),
        )
    }

    fn serve(
        database: TestDatabase,
        expected: registry_breg::postgres::ExpectedRegistryIdentity,
        compiled: Arc<registry_breg::CompiledRegistry>,
        idp: MockIdp,
    ) -> Self {
        let mut verifier_config = oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()]);
        verifier_config.allowed_clients = vec![
            "test-client".to_owned(),
            "test-agent-client".to_owned(),
            "test-service-client".to_owned(),
        ];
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
            ("test-service-client".to_owned(), ActorKind::Service),
        ])));
        let authenticator = Arc::new(
            RegistryAuthenticator::with_issuers(
                &compiled,
                vec![issuer],
                AuthorityClaimConfig::new("sub", Some("purpose".to_owned()))
                    .with_contextual_claims(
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
            .with_postgres_mutations(Arc::clone(&mutations)),
        );
        let app = authenticated_router(service, authenticator);
        Self {
            database,
            expected,
            app,
            idp,
            audit_capture,
            mutations,
        }
    }

    fn service_token(&self, subject: &str, scope: &str) -> String {
        self.idp.mint_token(json!({
            "iss": self.idp.issuer(),
            "aud": AUDIENCE,
            "sub": subject,
            "azp": "test-service-client",
            "scope": scope,
            "client_id": "test-service-client",
            "exp": 4_102_444_800_i64,
            "iat": 1_700_000_000_i64
        }))
    }

    fn non_delegated_agent_token(&self, subject: &str, scope: &str) -> String {
        self.idp.mint_token(json!({
            "iss": self.idp.issuer(),
            "aud": AUDIENCE,
            "sub": subject,
            "azp": "test-agent-client",
            "scope": scope,
            "client_id": "test-agent-client",
            "exp": 4_102_444_800_i64,
            "iat": 1_700_000_000_i64
        }))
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
        let is_patch = method == Method::PATCH;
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
                    let ct = if is_patch {
                        "application/json-patch+json"
                    } else {
                        "application/json"
                    };
                    builder = builder.header("content-type", ct);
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

    #[allow(clippy::too_many_arguments)]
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

    // The Proposal records org1, so a member request WITHOUT acting-for is
    // concealed (404) before its ETag is compared.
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
    assert_eq!(s, StatusCode::NOT_FOUND, "{bad_etag}");
    assert_eq!(bad_etag["code"], "resource.not-found");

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
    let parties = all["parties"].as_array().unwrap();
    assert_eq!(parties.len(), 2, "{all}");
    assert_eq!(
        all,
        json!({
            "register": AUDIENCE,
            "parties": parties,
            "pageInfo": {"hasMore": false, "nextCursor": null},
        }),
        "{all}"
    );
    let raw_all = all.to_string();
    assert!(!raw_all.contains("Windowed"), "no display label: {all}");
    assert!(!raw_all.contains(&org_expired), "expired omitted: {all}");
    assert!(!raw_all.contains(&org_future), "future omitted: {all}");
    assert!(!raw_all.contains(&org_inactive), "inactive omitted: {all}");

    let windowed_entry = parties
        .iter()
        .find(|p| p["party"] == org_windowed)
        .expect("windowed party listed");
    assert_eq!(
        windowed_entry,
        &json!({
            "party": &org_windowed,
            "recordType": "organization",
            "sources": [{
                "recordType": "membership",
                "profiles": ["limited", "member", "observer"],
                "validFrom": "2020-01-01T00:00:00Z",
                "validUntil": "2099-01-01T00:00:00Z",
            }],
        }),
        "{windowed_entry}"
    );

    let open_entry = parties
        .iter()
        .find(|p| p["party"] == org_open)
        .expect("open party listed");
    assert_eq!(
        open_entry,
        &json!({
            "party": &org_open,
            "recordType": "organization",
            "sources": [{
                "recordType": "membership",
                "profiles": ["limited", "member", "observer"],
            }],
        }),
        "{open_entry}"
    );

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
    let cursor = p1["pageInfo"]["nextCursor"].as_str().unwrap().to_owned();
    assert_eq!(
        p1,
        json!({
            "register": AUDIENCE,
            "parties": [&parties[0]],
            "pageInfo": {"hasMore": true, "nextCursor": &cursor},
        }),
        "{p1}"
    );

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
    assert_eq!(
        p2,
        json!({
            "register": AUDIENCE,
            "parties": [&parties[1]],
            "pageInfo": {"hasMore": false, "nextCursor": null},
        }),
        "{p2}"
    );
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
    assert_eq!(
        empty,
        json!({
            "register": AUDIENCE,
            "parties": [],
            "pageInfo": {"hasMore": false, "nextCursor": null},
        }),
        "{empty}"
    );

    // 4. Sending Registry-Acting-For on /v1/acting-for/parties is refused.
    // The shared gate refuses a malformed header before the route runs and
    // writes no audit record; a well-formed header reaches the route, which
    // audits its refusal.
    let parties_refusals = || {
        fixture
            .audit_capture
            .entries()
            .iter()
            .filter(|e| {
                e["record"]["operationId"] == "acting-for.parties.list"
                    && (e["record"]["phase"] == "refusal" || e["record"]["outcome"] == "refused")
            })
            .count()
    };
    let refusals_before = parties_refusals();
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
    assert_eq!(parties_refusals(), refusals_before);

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
    assert_eq!(parties_refusals(), refusals_before + 1);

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

#[tokio::test]
async fn real_postgres_acting_for_pool_isolation_across_aborted_transaction() {
    // Pool size 1 guarantees every request shares the exact same physical PostgreSQL connection.
    let project = acting_for_project();
    let compiled = Arc::new(
        compile_project(
            &parse_project_json(&serde_json::to_vec(&project).unwrap()).unwrap(),
            &[],
            CompileProfile::Production,
        )
        .expect("compiles"),
    );
    let database = TestDatabase::create(1).await;
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .unwrap();
    let (migration, task) = database.connect_migration().await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .unwrap();
    let expected = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            package_id: "pool-iso",
            database_id: "db-pool-iso",
            label: "pool-iso-1",
        },
    )
    .await
    .unwrap();
    task.abort();

    let org_a = Uuid::new_v4();
    let org_b = Uuid::new_v4();
    let org_t = &compiled.entities()["organization"].physical_table;
    let org_name = &compiled.entities()["organization"].fields["name"].physical_name;
    let org_owner = &compiled.entities()["organization"].fields["owner"].physical_name;
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{org_t}\"
                     (record_id, record_revision, record_lifecycle, active_package_revision, \"{org_name}\", \"{org_owner}\")
                 VALUES ($1, 1, 'active', $3, 'Org A', 'member-iso'),
                        ($2, 1, 'active', $3, 'Org B', 'member-iso')"
            ),
            &[&org_a, &org_b, &expected.activation_id],
        )
        .await
        .unwrap();

    let mem = &compiled.entities()["membership"];
    let mtable = &mem.physical_table;
    let mkey = &mem.fields["organization"].physical_name;
    let mprin = &mem.fields["principal"].physical_name;
    let mact = &mem.fields["active"].physical_name;
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{mtable}\"
                     (record_id, record_revision, record_lifecycle, active_package_revision, \"{mkey}\", \"{mprin}\", \"{mact}\")
                 VALUES ($1, 1, 'active', $4, $2, 'member-iso', true),
                        ($3, 1, 'active', $4, $5, 'member-iso', true)"
            ),
            &[&Uuid::new_v4(), &org_a, &Uuid::new_v4(), &expected.activation_id, &org_b],
        )
        .await
        .unwrap();

    let fac = &compiled.entities()["facility"];
    let ftable = &fac.physical_table;
    let forg = &fac.fields["organization"].physical_name;
    let flabel = &fac.fields["label"].physical_name;
    let fnum = &fac.fields["number"].physical_name;
    database
        .admin
        .execute(
            &format!(
                "INSERT INTO registry_data.\"{ftable}\"
                     (record_id, record_revision, record_lifecycle, active_package_revision, \"{forg}\", \"{flabel}\", \"{fnum}\")
                 VALUES ($1, 1, 'active', $4, $2, 'Fac A', 'FAC-ISO-A'),
                        ($3, 1, 'active', $4, $5, 'Fac B', 'FAC-ISO-B')"
            ),
            &[&Uuid::new_v4(), &org_a, &Uuid::new_v4(), &expected.activation_id, &org_b],
        )
        .await
        .unwrap();

    // TestDatabase::create(1) configures a pool of size 1; assert pg_backend_pid() matches.
    let pool = database.runtime_config.build_pool().unwrap();

    // Transaction 1 sets registry.acting_for = org_a and aborts on a SQL error.
    let pid1: i32 = {
        let mut conn = pool.get_for_test().await.unwrap();
        let tx = conn.transaction().await.unwrap();
        let pid: i32 = tx
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        tx.execute(
            "SELECT set_config('registry.principal', 'member-iso', true),
                    set_config('registry.access_profile', 'member', true),
                    set_config('registry.purpose', '', true),
                    set_config('registry.row_boundaries', '[]', true),
                    set_config('registry.active_package_revision', $1, true),
                    set_config('registry.recipients', '', true),
                    set_config('registry.acting_for', $2, true)",
            &[&expected.activation_id, &org_a.to_string()],
        )
        .await
        .unwrap();
        let count_a: i64 = tx
            .query_one(
                &format!("SELECT count(*) FROM registry_data.\"{ftable}\""),
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(count_a, 1, "acting_for=org_a narrows to 1 facility");
        // Deliberately abort the transaction with a division-by-zero error.
        assert!(tx.execute("SELECT 1 / 0", &[]).await.is_err());
        // Rollback/drop returns the exact same physical connection to the pool.
        let _ = tx.rollback().await;
        pid
    };

    // Transaction 2 reuses the exact same pooled connection WITHOUT setting registry.acting_for.
    {
        let mut conn = pool.get_for_test().await.unwrap();
        let tx = conn.transaction().await.unwrap();
        let pid2: i32 = tx
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            pid1, pid2,
            "must reuse the exact same PostgreSQL backend connection"
        );
        let leaked: Option<String> = tx
            .query_one(
                "SELECT NULLIF(current_setting('registry.acting_for', true), '')",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(
            leaked.is_none(),
            "registry.acting_for must not leak across an aborted transaction on a pooled connection: {leaked:?}"
        );
        tx.execute(
            "SELECT set_config('registry.principal', 'member-iso', true),
                    set_config('registry.access_profile', 'member', true),
                    set_config('registry.purpose', '', true),
                    set_config('registry.row_boundaries', '[]', true),
                    set_config('registry.active_package_revision', $1, true),
                    set_config('registry.recipients', '', true)",
            &[&expected.activation_id],
        )
        .await
        .unwrap();
        let count_all: i64 = tx
            .query_one(
                &format!("SELECT count(*) FROM registry_data.\"{ftable}\""),
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            count_all, 2,
            "without Registry-Acting-For on the reused connection, both facilities are visible"
        );
        tx.rollback().await.unwrap();
    }

    database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_proposal_oracle_messages_attachments_submission_and_apply_expiry()
{
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-prop", "membership:use");

    let org1 = fixture
        .create_org_with_owner(&steward, "Prop Org 1", Some("member-prop"), "po-1")
        .await;
    let org2 = fixture
        .create_org_with_owner(&steward, "Prop Org 2", Some("member-prop"), "po-2")
        .await;
    let org3 = fixture
        .create_org_with_owner(&steward, "Prop Org 3", Some("member-prop"), "po-3")
        .await;
    let _mem1 = fixture
        .create_membership(&steward, &org1, "member-prop", true, None, None, "pm-1")
        .await;
    let (mem2_id, mem2_etag) = fixture
        .create_membership(&steward, &org2, "member-prop", true, None, None, "pm-2")
        .await;

    // Create a facility in org1 for Action availability testing (F1).
    let (s, _, fac1) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[("idempotency-key", "pf-1"), ("registry-acting-for", &org1)],
            Some(json!({"data": {"organization": org1, "label": "open"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{fac1}");
    let fac1_id = fac1["data"]["recordId"].as_str().unwrap().to_owned();

    // F1: Action availability binds and enforces Registry-Acting-For.
    let (s, _, avail_ok) = fixture
        .send(
            Method::POST,
            "/v1/actions/close-facility/availability?accessProfile=member",
            &member,
            &[("registry-acting-for", &org1)],
            Some(json!({"targetInput": "facility", "input": {"facility": fac1_id}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "availability under org1: {avail_ok}");
    assert_eq!(avail_ok["availability"]["available"], true);

    let (s, _, avail_unheld) = fixture
        .send(
            Method::POST,
            "/v1/actions/close-facility/availability?accessProfile=member",
            &member,
            &[("registry-acting-for", &org3)],
            Some(json!({"targetInput": "facility", "input": {"facility": fac1_id}})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{avail_unheld}");
    assert_eq!(avail_unheld["code"], "acting-for.not-held");

    let (s, _, avail_wrong) = fixture
        .send(
            Method::POST,
            "/v1/actions/close-facility/availability?accessProfile=member",
            &member,
            &[("registry-acting-for", &org2)],
            Some(json!({"targetInput": "facility", "input": {"facility": fac1_id}})),
        )
        .await;
    assert_eq!(
        s,
        StatusCode::NOT_FOUND,
        "wrong party must not inspect org1's facility availability: {avail_wrong}"
    );
    assert_eq!(avail_wrong["code"], "resource.not-found");

    // Start a Proposal under org1.
    let (s, headers, prop1) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "po-start-1"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({"input": {"organization": org1, "label": "New Org1 Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{prop1}");
    let prop1_id = prop1["id"].as_str().unwrap().to_owned();
    let prop1_etag = headers.get("etag").unwrap().to_str().unwrap().to_owned();
    let missing_id = Uuid::new_v4().to_string();

    // F11: Proposal existence oracle — existing unvisible Proposal ID vs nonexistent UUID
    // produce byte-identical responses (status, headers, problem JSON excluding traceId).
    let normalize_problem = |mut body: Value| -> Value {
        body.as_object_mut().unwrap().remove("traceId");
        body
    };
    for (label, acting_for, expected_status, expected_code) in [
        (
            "malformed",
            "not-a-uuid",
            StatusCode::BAD_REQUEST,
            "request.acting-for-invalid",
        ),
        (
            "unheld-party",
            org3.as_str(),
            StatusCode::FORBIDDEN,
            "acting-for.not-held",
        ),
        (
            "other-held-party",
            org2.as_str(),
            StatusCode::NOT_FOUND,
            "resource.not-found",
        ),
    ] {
        let (s_exist, h_exist, b_exist) = fixture
            .send(
                Method::GET,
                &format!("/v1/proposals/{prop1_id}?accessProfile=member"),
                &member,
                &[("registry-acting-for", acting_for)],
                None,
            )
            .await;
        let (s_miss, h_miss, b_miss) = fixture
            .send(
                Method::GET,
                &format!("/v1/proposals/{missing_id}?accessProfile=member"),
                &member,
                &[("registry-acting-for", acting_for)],
                None,
            )
            .await;
        assert_eq!(s_exist, expected_status, "{label} existing: {b_exist}");
        assert_eq!(s_miss, expected_status, "{label} missing: {b_miss}");
        assert_eq!(b_exist["code"], expected_code);
        assert_eq!(
            normalize_problem(b_exist),
            normalize_problem(b_miss),
            "{label}: existing vs missing proposal responses must be identical"
        );
        assert_eq!(
            h_exist.get("content-type"),
            h_miss.get("content-type"),
            "{label}: content-type must match"
        );
        assert_eq!(
            h_exist.get("cache-control"),
            h_miss.get("cache-control"),
            "{label}: cache-control must match"
        );
    }

    // F3: Upload and download a Proposal attachment under acting-for=org1.
    let (s, att_headers, att_up) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/proposals/{prop1_id}/attachments/support?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "att-up-1"),
                ("if-match", &prop1_etag),
                ("registry-acting-for", &org1),
                ("content-type", "text/plain"),
            ],
            None,
        )
        .await;
    // Empty text/plain upload may be refused; send non-empty bytes via raw request if needed.
    let prop1_etag = if s == StatusCode::OK {
        att_headers
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    } else {
        let req = Request::builder()
            .method(Method::PATCH)
            .uri(format!(
                "/v1/proposals/{prop1_id}/attachments/support?accessProfile=member"
            ))
            .header("authorization", format!("Bearer {member}"))
            .header("idempotency-key", "att-up-bytes")
            .header("if-match", &prop1_etag)
            .header("registry-acting-for", &org1)
            .header("content-type", "text/plain")
            .body(Body::from("supporting note"))
            .unwrap();
        let resp = send_and_check_echo(&fixture.app, req).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "attachment upload failed: {att_up}"
        );
        resp.headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    };
    // Submit prop1 under org1.
    let (s, sub_headers, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{prop1_id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "po-sub-1"),
                ("if-match", &prop1_etag),
                ("registry-acting-for", &org1),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{submitted}");
    let sub_etag = sub_headers
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // Download under org1 succeeds; under org2 is 404; under org3 is 403 acting-for.not-held.
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "/v1/proposals/{prop1_id}/attachments/support?submissionVersion=1&accessProfile=member"
        ))
        .header("authorization", format!("Bearer {member}"))
        .header("registry-acting-for", &org1)
        .body(Body::empty())
        .unwrap();
    let dl_ok = send_and_check_echo(&fixture.app, request).await;
    assert_eq!(dl_ok.status(), StatusCode::OK);
    let (s, _, dl_other) = fixture
        .send(
            Method::GET,
            &format!(
                "/v1/proposals/{prop1_id}/attachments/support?submissionVersion=1&accessProfile=member"
            ),
            &member,
            &[("registry-acting-for", &org2)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{dl_other}");
    let (s, _, dl_unheld) = fixture
        .send(
            Method::GET,
            &format!(
                "/v1/proposals/{prop1_id}/attachments/support?submissionVersion=1&accessProfile=member"
            ),
            &member,
            &[("registry-acting-for", &org3)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{dl_unheld}");
    assert_eq!(dl_unheld["code"], "acting-for.not-held");

    // F12: GET /v1/proposals/{id}/submissions/1 includes actingFor == org1.
    let (s, _, submission) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{prop1_id}/submissions/1?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{submission}");
    assert_eq!(submission["actingFor"], org1);

    // F2: Proposal messages (write, list, mark read) bind and enforce acting-for.
    let (s, msg_headers, msg_written) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{prop1_id}/messages?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "po-msg-1"),
                ("if-match", &sub_etag),
                ("registry-acting-for", &org1),
            ],
            Some(json!({"text": "Please review clinic one"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{msg_written}");
    let _msg_etag = msg_headers
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let (s, _, msgs_ok) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{prop1_id}/messages?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{msgs_ok}");
    assert_eq!(msgs_ok["items"].as_array().unwrap().len(), 1, "{msgs_ok}");
    let (s, _, msgs_other) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{prop1_id}/messages?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org2)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{msgs_other}");
    let (s, _, msgs_unheld) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{prop1_id}/messages?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org3)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{msgs_unheld}");
    assert_eq!(msgs_unheld["code"], "acting-for.not-held");

    // F4: review-status enforces acting-for on membership profile, refuses 400 on non-membership steward.
    let (s, _, rs_ok) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{prop1_id}/review-status?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{rs_ok}");
    let (s, _, rs_non_mem) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{prop1_id}/review-status?accessProfile=steward"),
            &steward,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{rs_non_mem}");
    assert_eq!(rs_non_mem["code"], "request.acting-for-not-applicable");

    // F9: Proposal list with include=targets carries Registry-Acting-For onto target reads.
    let (s, _, list_targets) = fixture
        .send(
            Method::GET,
            "/v1/proposals?accessProfile=member&include=targets",
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{list_targets}");
    assert_eq!(list_targets["items"].as_array().unwrap().len(), 1);
    assert_eq!(list_targets["items"][0]["id"], prop1_id);
    assert_eq!(
        list_targets["items"][0]["targets"][0]["title"],
        "Prop Org 1"
    );

    // F12: Non-Apply Proposal writes (start, submit, message) all recorded `memberships` in terminal audit.
    let entries = fixture.audit_capture.entries();
    for op_substr in ["start", "submit", "message"] {
        assert!(
            entries.iter().any(|e| {
                e["record"]["phase"] == "terminal"
                    && e["record"]["outcome"] == "committed"
                    && e["record"]["operationId"]
                        .as_str()
                        .is_some_and(|op| op.contains(op_substr))
                    && e["record"]["actingForReference"].is_string()
                    && e["record"]["memberships"].as_array().is_some_and(|m| {
                        !m.is_empty()
                            && m[0]["recordType"] == "membership"
                            && m[0]["recordRevision"].as_i64().is_some_and(|r| r >= 1)
                    })
            }),
            "Proposal {op_substr} terminal audit must record memberships with revision"
        );
    }

    // F18 Priority #4: Membership revoked between Submit and Apply refuses Apply.
    let (s, p2_h, p2) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "po-start-2"),
                ("registry-acting-for", &org2),
            ],
            Some(json!({"input": {"organization": org2, "label": "Will Fail Apply"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p2}");
    let p2_id = p2["id"].as_str().unwrap().to_owned();
    let p2_etag = p2_h.get("etag").unwrap().to_str().unwrap().to_owned();
    let (s, p2_sub_h, p2_sub) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{p2_id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "po-sub-2"),
                ("if-match", &p2_etag),
                ("registry-acting-for", &org2),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{p2_sub}");
    let p2_sub_etag = p2_sub_h.get("etag").unwrap().to_str().unwrap().to_owned();
    let p2_digest = p2_sub["effectDigest"].as_str().unwrap().to_owned();

    // Revoke org2 membership BEFORE Apply.
    let (s, _, revoked) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/memberships/{mem2_id}?accessProfile=steward"),
            &steward,
            &[("idempotency-key", "revoke-mem2"), ("if-match", &mem2_etag)],
            Some(json!([{"op": "replace", "path": "/data/active", "value": false}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revoked}");

    // Apply must now be refused with 403 acting-for.not-held.
    let (s, _, apply_refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{p2_id}/apply?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "po-apply-2"),
                ("if-match", &p2_sub_etag),
                ("registry-acting-for", &org2),
            ],
            Some(json!({"submissionVersion": 1, "effectDigest": p2_digest})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{apply_refused}");
    assert_eq!(apply_refused["code"], "acting-for.not-held");

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_ingestion_runs_bind_party_and_refuse_revoked_and_non_membership()
{
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-ing", "membership:use");

    let org1 = fixture.create_org(&steward, "Ing Org 1", "ing-o1").await;
    let org2 = fixture.create_org(&steward, "Ing Org 2", "ing-o2").await;
    let (mem1_id, mem1_etag) = fixture
        .create_membership(&steward, &org1, "member-ing", true, None, None, "ing-m1")
        .await;
    fixture
        .create_membership(&steward, &org2, "member-ing", true, None, None, "ing-m2")
        .await;

    let chunk_items = vec![json!({
        "operation": "create",
        "data": {"organization": org1, "label": "Ingested Clinic"}
    })];
    let canonical_bytes =
        registry_platform_canonical_json::canonicalize_json(&json!({"items": chunk_items}))
            .unwrap();
    let chunk_digest: String = <sha2::Sha256 as sha2::Digest>::digest(&canonical_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let run_body = json!({
        "packageRevision": fixture.expected.package_digest,
        "schemaFingerprint": fixture.expected.schema_fingerprint,
        "profileId": "member",
        "operation": "create",
        "inputDigest": chunk_digest,
        "inputLength": canonical_bytes.len(),
        "itemCount": 1,
        "chunkCount": 1,
        "chunkAlgorithmVersion": "greedy-canonical-http-batch-v1"
    });

    // Non-membership steward profile refuses Registry-Acting-For on ingestion runs with 400.
    let mut steward_run = run_body.clone();
    steward_run["profileId"] = json!("steward");
    let (s, _, non_mem) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities/ingestion-runs?accessProfile=steward",
            &steward,
            &[("registry-acting-for", &org1)],
            Some(steward_run),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{non_mem}");
    assert_eq!(non_mem["code"], "request.acting-for-not-applicable");

    // Membership-bounded member creates an ingestion run bound to org1.
    let (s, _, created) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities/ingestion-runs?accessProfile=member",
            &member,
            &[("registry-acting-for", &org1)],
            Some(run_body),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let run_id = created["run"]["runId"].as_str().unwrap().to_owned();

    // Listing under org1 shows the run; listing under org2 does NOT.
    let (s, _, list1) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities/ingestion-runs?accessProfile=member",
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{list1}");
    assert_eq!(list1["runs"].as_array().unwrap().len(), 1);

    let (s, _, list2) = fixture
        .send(
            Method::GET,
            "/v1/records/facilities/ingestion-runs?accessProfile=member",
            &member,
            &[("registry-acting-for", &org2)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{list2}");
    assert_eq!(list2["runs"].as_array().unwrap().len(), 0);

    // Reading the run under org2 is refused with profile-mismatch (bound context differs).
    let (s, _, read_wrong) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/ingestion-runs/{run_id}?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org2)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{read_wrong}");
    assert_eq!(read_wrong["code"], "ingestion.profile-mismatch");

    // Submitting chunk 0 under org1 succeeds and writes changeContext.actingFor == org1.
    let (s, _, chunk_res) = fixture
        .send(
            Method::POST,
            &format!("/v1/records/facilities/ingestion-runs/{run_id}/chunks?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            Some(json!({
                "chunkIndex": 0,
                "digest": chunk_digest,
                "prefixDigest": chunk_digest,
                "items": chunk_items
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{chunk_res}");
    let fac_id = chunk_res["receipt"]["batch"]["results"][0]["record"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (s, _, revs) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{fac_id}/revisions?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revs}");
    assert_eq!(revs["items"][0]["changeContext"]["actingFor"], org1);

    // Ingestion run audit entries carry actingForReference.
    let entries = fixture.audit_capture.entries();
    assert!(
        entries.iter().any(|e| {
            e["record"]["kind"] == "ingestionRun"
                && e["record"]["outcome"] == "created"
                && e["record"]["actingForReference"].is_string()
        }),
        "ingestion run created audit must carry actingForReference"
    );

    // Revoking org1 membership causes read, list, receipt recovery, and cancel to return 403 acting-for.not-held.
    let (s, _, _) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/memberships/{mem1_id}?accessProfile=steward"),
            &steward,
            &[("idempotency-key", "rev-ing-m1"), ("if-match", &mem1_etag)],
            Some(json!([{"op": "replace", "path": "/data/active", "value": false}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    for (method, path) in [
        (Method::GET, "/v1/records/facilities/ingestion-runs?accessProfile=member".to_owned()),
        (Method::GET, format!("/v1/records/facilities/ingestion-runs/{run_id}?accessProfile=member")),
        (Method::GET, format!("/v1/records/facilities/ingestion-runs/{run_id}/chunks/0/receipt?accessProfile=member")),
        (Method::POST, format!("/v1/records/facilities/ingestion-runs/{run_id}/cancel?accessProfile=member")),
    ] {
        let (s, _, refused) = fixture
            .send(method.clone(), &path, &member, &[("registry-acting-for", &org1)], None)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {path}: {refused}");
        assert_eq!(refused["code"], "acting-for.not-held");
    }

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_parties_refusals_cursor_without_limit_and_task_grant() {
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-p14", "membership:use");
    let service_tok = fixture.service_token("svc-caller", "membership:use");
    let agent_tok = fixture.non_delegated_agent_token("agent-caller", "membership:use");

    let org1 = fixture.create_org(&steward, "P14 Org 1", "p14-1").await;
    let org2 = fixture.create_org(&steward, "P14 Org 2", "p14-2").await;
    let org_task = fixture
        .create_org(&steward, "P14 Task Org", "p14-task")
        .await;
    let org_scoped = fixture
        .create_org(&steward, "P14 Scoped Org", "p14-scoped")
        .await;

    fixture
        .create_membership(&steward, &org1, "member-p14", true, None, None, "p14-m1")
        .await;
    fixture
        .create_membership(&steward, &org2, "member-p14", true, None, None, "p14-m2")
        .await;
    // Create active rows in task-gated-membership and scoped-membership for member-p14.
    let scoped_admin = fixture.token("steward", "records:manage scoped:extra");
    let (s, _, body) = fixture
        .send(
            Method::POST,
            "/v1/records/task-gated-memberships?accessProfile=scoped-admin",
            &scoped_admin,
            &[("idempotency-key", "p14-tg")],
            Some(json!({"data": {"organization": org_task, "principal": "member-p14", "active": true}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    let (s, _, body) = fixture
        .send(
            Method::POST,
            "/v1/records/scoped-memberships?accessProfile=scoped-admin",
            &scoped_admin,
            &[("idempotency-key", "p14-sc")],
            Some(json!({"data": {"organization": org_scoped, "principal": "member-p14", "active": true}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");

    // 1. Neither task-gated-member (caller has no task grant) nor scoped-member (caller lacks
    //    scoped:extra accessRequirements) is advertised in GET /v1/acting-for/parties.
    let (s, _, all) = fixture
        .send(Method::GET, "/v1/acting-for/parties", &member, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{all}");
    let parties = all["parties"].as_array().unwrap();
    assert_eq!(parties.len(), 2, "only org1 and org2 should appear: {all}");
    assert!(
        !all.to_string().contains(&org_task),
        "task-gated org must be omitted: {all}"
    );
    assert!(
        !all.to_string().contains(&org_scoped),
        "scoped org must be omitted: {all}"
    );

    // 2. Cursor works WITHOUT repeating `limit`.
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
            &format!("/v1/acting-for/parties?cursor={cursor}"),
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "cursor without limit must succeed: {p2}");
    assert_eq!(p2["parties"].as_array().unwrap().len(), 1);
    assert_eq!(p2["pageInfo"]["hasMore"], false);
    assert_ne!(p1["parties"][0]["party"], p2["parties"][0]["party"]);

    // 3. Invalid cursor returns 400 query.cursor-invalid AND records refusal audit.
    let before_count = fixture.audit_capture.entries().len();
    let (s, _, bad_cur) = fixture
        .send(
            Method::GET,
            "/v1/acting-for/parties?cursor=not-a-valid-cursor",
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{bad_cur}");
    assert_eq!(bad_cur["code"], "query.cursor-invalid");
    let after_entries = fixture.audit_capture.entries();
    assert!(
        after_entries[before_count..].iter().any(|e| {
            e["record"]["operationId"] == "acting-for.parties.list"
                && (e["record"]["phase"] == "refusal" || e["record"]["outcome"] == "refused")
        }),
        "invalid cursor must record a refusal audit entry"
    );

    // 4. Invalid limit, malformed percent-encoding on known params, and unknown
    //    query params return 400 query.invalid without echoing caller values.
    let query_audit_before = fixture.audit_capture.entries().len();
    let query_cases: [(&str, Option<&str>, &[&str]); 6] = [
        ("limit=0", Some("limit"), &[]),
        ("limit=201", Some("limit"), &[]),
        ("limit=abc", Some("limit"), &[]),
        (
            "limit=%GG-limit-canary",
            Some("limit"),
            &["%GG-limit-canary", "%GG"],
        ),
        (
            "cursor=%GG-cursor-canary",
            Some("cursor"),
            &["%GG-cursor-canary", "%GG"],
        ),
        ("unknown=1", None, &["unknown"]),
    ];
    for (query, expected_field_path, canaries) in query_cases {
        let (s, _, bad_q) = fixture
            .send(
                Method::GET,
                &format!("/v1/acting-for/parties?{query}"),
                &member,
                &[],
                None,
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(bad_q["code"], "query.invalid", "{query}");
        assert_eq!(bad_q["detail"], "The query request is invalid.", "{query}");
        assert_eq!(
            bad_q.get("fieldPath"),
            expected_field_path.map(Value::from).as_ref(),
            "{query}"
        );
        let rendered = bad_q.to_string();
        for &canary in canaries {
            assert!(!rendered.contains(canary), "{query}: echoed canary");
        }
    }
    let query_audit_entries = fixture.audit_capture.entries();
    let query_audit_text = serde_json::to_string(&query_audit_entries[query_audit_before..])
        .expect("audit serializes");
    for canary in ["%GG-limit-canary", "%GG-cursor-canary", "%GG", "unknown"] {
        assert!(
            !query_audit_text.contains(canary),
            "query refusal audit echoed canary"
        );
    }

    // 5. Non-delegated ActorKind::Service and ActorKind::Agent tokens are
    //    listed like any principal: these hold no membership row under a
    //    profile they reach, so their list is empty.
    for (label, tok) in [("service", &service_tok), ("agent", &agent_tok)] {
        let (s, _, listed) = fixture
            .send(Method::GET, "/v1/acting-for/parties", tok, &[], None)
            .await;
        assert_eq!(s, StatusCode::OK, "{label}: {listed}");
        assert_eq!(listed["parties"], json!([]), "{label}: {listed}");
    }

    fixture.database.cleanup().await;
}

fn etag_of(headers: &axum::http::HeaderMap) -> String {
    headers.get("etag").unwrap().to_str().unwrap().to_owned()
}

#[tokio::test]
async fn real_postgres_acting_for_proposal_requires_the_recorded_party_on_every_member_request() {
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-rp", "membership:use");
    let org_a = fixture
        .create_org_with_owner(&steward, "RP Org A", Some("member-rp"), "rp-org-a")
        .await;
    let org_b = fixture
        .create_org_with_owner(&steward, "RP Org B", Some("member-rp"), "rp-org-b")
        .await;
    fixture
        .create_membership(&steward, &org_a, "member-rp", true, None, None, "rp-mem-a")
        .await;
    fixture
        .create_membership(&steward, &org_b, "member-rp", true, None, None, "rp-mem-b")
        .await;

    let start = |key: &'static str| {
        let org_a = org_a.clone();
        let member = member.clone();
        let fixture = &fixture;
        async move {
            let (s, headers, body) = fixture
                .send(
                    Method::POST,
                    "/v1/actions/propose-facility/proposals?accessProfile=member",
                    &member,
                    &[("idempotency-key", key), ("registry-acting-for", &org_a)],
                    Some(json!({"input": {"organization": org_a, "label": "Party A Clinic"}})),
                )
                .await;
            assert_eq!(s, StatusCode::CREATED, "{body}");
            assert_eq!(body["actingFor"], org_a);
            (body["id"].as_str().unwrap().to_owned(), etag_of(&headers))
        }
    };

    // Without the header, a Proposal that records party A is concealed from
    // the member on Get and hands out no ETag.
    let (id, start_etag) = start("rp-start-1").await;
    let (s, headers, hidden) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?accessProfile=member"),
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{hidden}");
    assert_eq!(hidden["code"], "resource.not-found");
    assert!(
        headers.get("etag").is_none(),
        "a refused Get carries no ETag"
    );

    // Editing the target to party B's organization without the header is refused.
    let edit_to_b = json!({"input": {"organization": org_b, "label": "Moved to B"}});
    let (s, _, edit_refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/edit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "rp-edit-none"),
                ("if-match", &start_etag),
            ],
            Some(edit_to_b.clone()),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{edit_refused}");
    assert_eq!(edit_refused["code"], "resource.not-found");

    // Submit without the header is refused.
    let (s, _, submit_refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "rp-submit-none"),
                ("if-match", &start_etag),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{submit_refused}");
    assert_eq!(submit_refused["code"], "resource.not-found");

    // Submit with the header for A succeeds; Apply without the header is refused.
    let (s, submit_headers, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "rp-submit-a"),
                ("if-match", &start_etag),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{submitted}");
    let apply_body = json!({
        "submissionVersion": submitted["submissionVersion"],
        "effectDigest": submitted["effectDigest"]
    });
    let submit_etag = etag_of(&submit_headers);
    let (s, _, apply_refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/apply?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "rp-apply-none"),
                ("if-match", &submit_etag),
            ],
            Some(apply_body.clone()),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{apply_refused}");
    assert_eq!(apply_refused["code"], "resource.not-found");

    // The same lifecycle with the header for A still works end to end.
    let (s, _, applied) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/apply?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "rp-apply-a"),
                ("if-match", &submit_etag),
                ("registry-acting-for", &org_a),
            ],
            Some(apply_body),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{applied}");

    let (second, _) = start("rp-start-2").await;
    let (s, headers, got) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{second}?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org_a)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{got}");
    // Inputs and links are decided under the same named party.
    assert_eq!(got["input"]["organization"], org_a, "{got}");
    assert!(got["links"]["edit"].is_object(), "{got}");
    let get_etag = etag_of(&headers);
    let (s, _, edited) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{second}/edit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "rp-edit-a"),
                ("if-match", &get_etag),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({"input": {"organization": org_a, "label": "Edited for A"}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{edited}");

    // A headerless list omits the party-recorded Proposals.
    let (s, _, listed) = fixture
        .send(
            Method::GET,
            "/v1/proposals?accessProfile=member",
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{listed}");
    assert!(listed["items"].as_array().unwrap().is_empty(), "{listed}");

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_steward_apply_records_the_submitted_party_without_memberships() {
    let mut project = acting_for_project();
    let steward_proposals =
        &mut project["accessProfiles"]["steward"]["permissions"]["proposals"][0];
    steward_proposals["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("apply"));
    let steward_facility = project["accessProfiles"]["steward"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["recordType"] == "facility")
        .expect("steward facility grant");
    steward_facility["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("revisions"));
    steward_facility["revisionAccess"] = json!(true);
    steward_facility["provenanceFields"] = json!(["actingFor"]);
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let guardian = fixture.token("guardian-sa", "membership:use");
    let org = fixture
        .create_org_with_owner(&steward, "SA Org", Some("guardian-sa"), "sa-org")
        .await;
    let (mandate_id, mandate_etag) = fixture
        .create_membership(
            &steward,
            &org,
            "guardian-sa",
            true,
            None,
            Some("2099-01-01T00:00:00Z"),
            "sa-mem",
        )
        .await;

    let (s, headers, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &guardian,
            &[
                ("idempotency-key", "sa-start"),
                ("registry-acting-for", &org),
            ],
            Some(json!({"input": {"organization": org, "label": "Steward Applied"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    let (s, _, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &guardian,
            &[
                ("idempotency-key", "sa-submit"),
                ("if-match", &etag_of(&headers)),
                ("registry-acting-for", &org),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{submitted}");

    // The guardian's mandate expires before anyone applies.
    let (s, _, expired) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/memberships/{mandate_id}?accessProfile=steward"),
            &steward,
            &[("idempotency-key", "sa-expire"), ("if-match", &mandate_etag)],
            Some(json!([{"op": "replace", "path": "/data/validUntil", "value": "2021-01-01T00:00:00Z"}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{expired}");

    // The steward applies under its own unrestricted grant, without the header.
    let (s, headers, steward_view) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?accessProfile=steward"),
            &steward,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{steward_view}");
    let (s, _, applied) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/apply?accessProfile=steward"),
            &steward,
            &[
                ("idempotency-key", "sa-apply"),
                ("if-match", &etag_of(&headers)),
            ],
            Some(json!({
                "submissionVersion": submitted["submissionVersion"],
                "effectDigest": submitted["effectDigest"]
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{applied}");
    let facility_id = applied["application"]["resultLinks"][0]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();

    // History names the party named at submission.
    let (s, _, revisions) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{facility_id}/revisions?accessProfile=steward"),
            &steward,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{revisions}");
    assert_eq!(revisions["items"][0]["changeContext"]["actingFor"], org);

    // The committed Apply audit records no membership rows for it.
    let applies: Vec<_> = fixture
        .audit_capture
        .entries()
        .into_iter()
        .filter(|entry| {
            entry["record"]["phase"] == "terminal"
                && entry["record"]["outcome"] == "committed"
                && entry["record"]["operationId"] == "proposals.propose-facility.apply"
        })
        .collect();
    assert_eq!(applies.len(), 1, "{applies:?}");
    assert!(
        applies[0]["record"].get("memberships").is_none(),
        "{}",
        applies[0]
    );

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_membership_write_refuses_when_its_admitting_rows_cannot_be_read()
{
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-lw", "membership:use");
    let org1 = fixture
        .create_org_with_owner(&steward, "LW Org 1", Some("member-lw"), "lw-org-1")
        .await;
    let org3 = fixture
        .create_org_with_owner(&steward, "LW Org 3", Some("member-lw"), "lw-org-3")
        .await;
    fixture
        .create_membership(&steward, &org1, "member-lw", true, None, None, "lw-mem-1")
        .await;
    let (s, _, facility) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[("idempotency-key", "lw-fac")],
            Some(json!({"data": {"organization": org1, "label": "open"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{facility}");
    let facility_id = facility["data"]["recordId"].as_str().unwrap().to_owned();
    let (s, headers, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-move/proposals?accessProfile=member",
            &member,
            &[("idempotency-key", "lw-start")],
            Some(json!({"input": {"facility": facility_id, "organization": org1}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    let start_etag = etag_of(&headers);

    // The facility moves to an organization the member holds no membership of,
    // so the row that admitted the Proposal can no longer be read for it.
    let (s, headers, current) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{facility_id}?accessProfile=steward"),
            &steward,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{current}");
    let (s, _, moved) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/facilities/{facility_id}?accessProfile=steward"),
            &steward,
            &[
                ("idempotency-key", "lw-move"),
                ("if-match", &etag_of(&headers)),
            ],
            Some(json!([{"op": "replace", "path": "/data/organization", "value": org3}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{moved}");

    let (s, _, refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &member,
            &[("idempotency-key", "lw-submit"), ("if-match", &start_etag)],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");
    assert!(
        !fixture.audit_capture.entries().iter().any(|entry| {
            entry["record"]["phase"] == "terminal"
                && entry["record"]["outcome"] == "committed"
                && entry["record"]["operationId"] == "proposals.propose-move.submit"
        }),
        "no submit commits without its admitting membership rows"
    );

    fixture.database.cleanup().await;
}

fn split_reader_project() -> Value {
    let mut project = acting_for_project();
    project["recordTypes"]["organization"]["titleField"] = json!("name");
    let membership = json!([{"field": "organization", "membership": "membership"}]);
    let owner = json!([{"field": "owner", "claim": "sub", "operator": "equals"}]);
    project["accessProfiles"]["split-reader"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["split:read"],
        "permissions": {
            "records": [
                {"recordType": "facility", "operations": ["get"], "rowBoundaries": "unrestricted",
                 "readableFields": ["organization", "label"]},
                {"recordType": "organization", "operations": ["get"], "rowBoundaries": "unrestricted",
                 "readableFields": ["name"]}
            ],
            "actions": [
                {"action": "close-facility", "operations": ["invoke"], "results": ["close"],
                 "targets": [{"recordType": "facility", "rowBoundaries": membership}]},
                {"action": "propose-facility", "operations": ["start"],
                 "targets": [{"recordType": "facility", "rowBoundaries": membership},
                             {"recordType": "organization", "rowBoundaries": owner}]}
            ],
            "proposals": [
                {"action": "propose-facility", "operations": ["get", "list"], "party": "owner",
                 "readableInputs": ["organization", "label"],
                 "targets": [{"recordType": "facility", "rowBoundaries": membership},
                             {"recordType": "organization", "rowBoundaries": owner}]}
            ]
        }
    });
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!("split-reader"));
    project
}

#[tokio::test]
async fn real_postgres_acting_for_refuses_auxiliary_reads_it_cannot_narrow() {
    let fixture = ActingForFixture::create_with(split_reader_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let reader = fixture.token("split-sr", "split:read");
    let org1 = fixture
        .create_org_with_owner(&steward, "SR Org 1", Some("split-sr"), "sr-org-1")
        .await;
    fixture
        .create_membership(&steward, &org1, "split-sr", true, None, None, "sr-mem-1")
        .await;
    let (s, _, facility) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=steward",
            &steward,
            &[("idempotency-key", "sr-fac")],
            Some(json!({"data": {"organization": org1, "label": "open"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{facility}");
    let facility_id = facility["data"]["recordId"].as_str().unwrap().to_owned();

    // The guard observation reads the facility through an unrestricted grant,
    // which cannot be narrowed to the named party.
    let (s, _, availability) = fixture
        .send(
            Method::POST,
            "/v1/actions/close-facility/availability?accessProfile=split-reader",
            &reader,
            &[("registry-acting-for", &org1)],
            Some(json!({"targetInput": "facility", "input": {"facility": facility_id}})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{availability}");
    assert_eq!(availability["code"], "request.acting-for-not-applicable");
    let (s, _, unnamed) = fixture
        .send(
            Method::POST,
            "/v1/actions/close-facility/availability?accessProfile=split-reader",
            &reader,
            &[],
            Some(json!({"targetInput": "facility", "input": {"facility": facility_id}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{unnamed}");

    // Target titles read the organization through an unrestricted grant.
    let (s, _, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=split-reader",
            &reader,
            &[("idempotency-key", "sr-start")],
            Some(json!({"input": {"organization": org1, "label": "Split Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    // Whether the title read narrows depends on the caller's grants, so the
    // refusal is audited.
    let list_refusals = || {
        fixture
            .audit_capture
            .entries()
            .iter()
            .filter(|e| {
                e["record"]["operationId"] == "proposals.list"
                    && e["record"]["phase"] == "refusal"
                    && e["record"]["actingForReference"].is_string()
            })
            .count()
    };
    let refusals_before = list_refusals();
    let (s, _, titled) = fixture
        .send(
            Method::GET,
            "/v1/proposals?accessProfile=split-reader&include=targets",
            &reader,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{titled}");
    assert_eq!(titled["code"], "request.acting-for-not-applicable");
    assert_eq!(list_refusals(), refusals_before + 1);
    // A malformed header is refused at the shared gate, before the list runs,
    // without an audit record of any kind for the list.
    let all_list_refusals = || {
        fixture
            .audit_capture
            .entries()
            .iter()
            .filter(|e| {
                e["record"]["operationId"] == "proposals.list" && e["record"]["phase"] == "refusal"
            })
            .count()
    };
    let all_before = all_list_refusals();
    let (s, _, malformed) = fixture
        .send(
            Method::GET,
            "/v1/proposals?accessProfile=split-reader&include=targets",
            &reader,
            &[("registry-acting-for", "not-a-uuid")],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{malformed}");
    assert_eq!(malformed["code"], "request.acting-for-invalid");
    assert_eq!(all_list_refusals(), all_before);
    let (s, _, untitled) = fixture
        .send(
            Method::GET,
            "/v1/proposals?accessProfile=split-reader&include=targets",
            &reader,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{untitled}");
    assert_eq!(untitled["items"][0]["targets"][0]["title"], "SR Org 1");

    fixture.database.cleanup().await;
}

fn service_member_project() -> Value {
    let mut project = acting_for_project();
    project["accessProfiles"]["service-member"] = json!({
        "principalClaim": "sub",
        "actorKind": "service",
        "requiredScopes": ["membership:service"],
        "permissions": {
            "records": [{
                "recordType": "facility",
                "operations": ["get", "list"],
                "rowBoundaries": [{"field": "organization", "membership": "membership"}],
                "readableFields": ["organization", "label"]
            }]
        }
    });
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!("service-member"));
    project
}

#[tokio::test]
async fn real_postgres_acting_for_service_principal_lists_and_names_the_parties_it_holds() {
    let fixture = ActingForFixture::create_with(service_member_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token("svc-holder", "membership:service");
    let delegated = fixture.delegated_token("svc-holder", TRUSTED_AGENT_ACTOR, "agent:member");
    let org1 = fixture.create_org(&steward, "SV Org 1", "sv-org-1").await;
    fixture
        .create_membership(&steward, &org1, "svc-holder", true, None, None, "sv-mem-1")
        .await;
    let (s, _, facility) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=steward",
            &steward,
            &[("idempotency-key", "sv-fac")],
            Some(json!({"data": {"organization": org1, "label": "Service Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{facility}");
    let facility_id = facility["data"]["recordId"].as_str().unwrap().to_owned();

    // A service principal holding a membership row in its own right lists it.
    let (s, _, parties) = fixture
        .send(Method::GET, "/v1/acting-for/parties", &service, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{parties}");
    let listed = parties["parties"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{parties}");
    assert_eq!(listed[0]["party"], org1, "{parties}");

    // ... and names it with the header, as the list says it may.
    let (s, _, read) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{facility_id}?accessProfile=service-member"),
            &service,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{read}");

    // A delegated token is refused on both.
    let (s, _, refused_list) = fixture
        .send(Method::GET, "/v1/acting-for/parties", &delegated, &[], None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{refused_list}");
    assert_eq!(refused_list["code"], "profile.not-authorized");
    let (s, _, refused_read) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{facility_id}?accessProfile=agent-member"),
            &delegated,
            &[("registry-acting-for", &org1)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{refused_read}");
    assert_eq!(refused_read["code"], "request.acting-for-not-applicable");

    fixture.database.cleanup().await;
}

fn proposed_membership_project() -> Value {
    let mut project = acting_for_project();
    let reference = |id: &str, target: &str| {
        json!({"id": id, "type": "reference", "target": target, "required": true,
               "classification": "internal"})
    };
    project["actions"]["propose-membership"] = json!({
        "execution": {"mode": "proposal", "proposal": {
            "review": {"type": "none"}, "application": {"mode": "manual"},
            "retention": {"mode": "operator-erase"}
        }},
        "inputs": [
            reference("organization", "organization"),
            {"id": "principal", "type": "string", "maximumLength": 80, "required": true,
             "classification": "internal"},
            {"id": "valid-from", "type": "timestamp", "required": true, "classification": "internal"},
            {"id": "valid-until", "type": "timestamp", "required": true, "classification": "internal"}
        ],
        "plan": {"type": "fixed", "effects": [{
            "id": "membership", "target": {"recordType": "membership"}, "operation": "create",
            "set": {"organization": {"fromInput": "organization"},
                    "principal": {"fromInput": "principal"},
                    "valid-from": {"fromInput": "valid-from"},
                    "valid-until": {"fromInput": "valid-until"},
                    "active": {"value": true}}
        }]}
    });
    let targets = json!([
        {"recordType": "organization", "rowBoundaries": "unrestricted"},
        {"recordType": "membership", "rowBoundaries": "unrestricted"}
    ]);
    let steward = project["accessProfiles"]["steward"]["permissions"]
        .as_object_mut()
        .unwrap();
    steward
        .entry("actions")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .unwrap()
        .push(
            json!({"action": "propose-membership", "operations": ["start"],
                     "targets": targets.clone()}),
        );
    steward["proposals"].as_array_mut().unwrap().push(json!({
        "action": "propose-membership", "operations": ["get", "submit", "apply"],
        "readableInputs": ["organization", "principal", "valid-from", "valid-until"],
        "targets": targets
    }));
    project
}

#[tokio::test]
async fn real_postgres_overlapping_membership_applied_through_a_proposal_answers_validity_overlap()
{
    let fixture = ActingForFixture::create_with(proposed_membership_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let org = fixture.create_org(&steward, "PM Org", "pm-org").await;
    let propose = |key: &'static str, from: &'static str, until: &'static str| {
        let org = org.clone();
        let steward = steward.clone();
        let fixture = &fixture;
        async move {
            let (s, headers, started) = fixture
                .send(
                    Method::POST,
                    "/v1/actions/propose-membership/proposals?accessProfile=steward",
                    &steward,
                    &[("idempotency-key", &format!("{key}-start"))],
                    Some(
                        json!({"input": {"organization": org, "principal": "pm-person",
                                          "validFrom": from, "validUntil": until}}),
                    ),
                )
                .await;
            assert_eq!(s, StatusCode::CREATED, "{started}");
            let id = started["id"].as_str().unwrap().to_owned();
            let (s, headers, submitted) = fixture
                .send(
                    Method::POST,
                    &format!("/v1/proposals/{id}/submit?accessProfile=steward"),
                    &steward,
                    &[
                        ("idempotency-key", &format!("{key}-submit")),
                        ("if-match", &etag_of(&headers)),
                    ],
                    Some(json!({})),
                )
                .await;
            assert_eq!(s, StatusCode::OK, "{submitted}");
            fixture
                .send(
                    Method::POST,
                    &format!("/v1/proposals/{id}/apply?accessProfile=steward"),
                    &steward,
                    &[
                        ("idempotency-key", &format!("{key}-apply")),
                        ("if-match", &etag_of(&headers)),
                    ],
                    Some(json!({
                        "submissionVersion": submitted["submissionVersion"],
                        "effectDigest": submitted["effectDigest"]
                    })),
                )
                .await
        }
    };
    let (s, _, first) = propose("pm-1", "2020-01-01T00:00:00Z", "2099-01-01T00:00:00Z").await;
    assert_eq!(s, StatusCode::OK, "{first}");
    let (s, _, overlap) = propose("pm-2", "2030-01-01T00:00:00Z", "2040-01-01T00:00:00Z").await;
    assert_eq!(s, StatusCode::CONFLICT, "{overlap}");
    assert_eq!(overlap["code"], "membership.validity-overlap");

    fixture.database.cleanup().await;
}

fn open_owner_project() -> Value {
    let mut project = acting_for_project();
    // The same token also reaches an owner grant on propose-facility that has
    // no membership boundary.
    project["accessProfiles"]["open-owner"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["open:owner"],
        "permissions": {
            "records": [
                {"recordType": "facility", "operations": ["get"], "rowBoundaries": "unrestricted",
                 "readableFields": ["organization", "label"]}
            ],
            "proposals": [{
                "action": "propose-facility",
                "operations": ["get", "list", "edit", "submit", "apply"],
                "party": "owner",
                "readableInputs": ["organization", "label"],
                "targets": [
                    {"recordType": "organization", "rowBoundaries": "unrestricted"},
                    {"recordType": "facility", "rowBoundaries": "unrestricted"}
                ]
            }]
        }
    });
    project
}

#[tokio::test]
async fn real_postgres_acting_for_owner_grant_without_membership_cannot_reach_a_party_recorded_proposal(
) {
    let fixture = ActingForFixture::create_with(open_owner_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-oo", "membership:use open:owner");
    let org_a = fixture
        .create_org_with_owner(&steward, "OO Org A", Some("member-oo"), "oo-org-a")
        .await;
    let org_b = fixture
        .create_org_with_owner(&steward, "OO Org B", Some("member-oo"), "oo-org-b")
        .await;
    fixture
        .create_membership(&steward, &org_a, "member-oo", true, None, None, "oo-mem-a")
        .await;
    let (s, headers, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "oo-start"),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({"input": {"organization": org_a, "label": "Party A Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    assert_eq!(started["actingFor"], org_a);
    let id = started["id"].as_str().unwrap().to_owned();
    let start_etag = etag_of(&headers);

    let (s, headers, hidden) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?accessProfile=open-owner"),
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{hidden}");
    assert_eq!(hidden["code"], "resource.not-found");
    assert!(headers.get("etag").is_none());
    let (s, _, listed) = fixture
        .send(
            Method::GET,
            "/v1/proposals?accessProfile=open-owner",
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{listed}");
    assert!(listed["items"].as_array().unwrap().is_empty(), "{listed}");
    let (s, _, edit_refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/edit?accessProfile=open-owner"),
            &member,
            &[("idempotency-key", "oo-edit"), ("if-match", &start_etag)],
            Some(json!({"input": {"organization": org_b, "label": "Moved to B"}})),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{edit_refused}");
    assert_eq!(edit_refused["code"], "resource.not-found");
    let (s, _, submit_refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=open-owner"),
            &member,
            &[("idempotency-key", "oo-submit"), ("if-match", &start_etag)],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{submit_refused}");
    assert_eq!(submit_refused["code"], "resource.not-found");

    // The membership-bounded owner grant with the recorded party still works.
    let (s, headers, got) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org_a)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{got}");
    let (s, _, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "oo-submit-a"),
                ("if-match", &etag_of(&headers)),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{submitted}");

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_headerless_write_is_concealed_before_membership_locks() {
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-hl", "membership:use");
    let org1 = fixture
        .create_org_with_owner(&steward, "HL Org 1", Some("member-hl"), "hl-org-1")
        .await;
    let org3 = fixture
        .create_org_with_owner(&steward, "HL Org 3", Some("member-hl"), "hl-org-3")
        .await;
    fixture
        .create_membership(&steward, &org1, "member-hl", true, None, None, "hl-mem-1")
        .await;
    let (s, _, facility) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[("idempotency-key", "hl-fac")],
            Some(json!({"data": {"organization": org1, "label": "open"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{facility}");
    let facility_id = facility["data"]["recordId"].as_str().unwrap().to_owned();
    let (s, headers, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-move/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "hl-start"),
                ("registry-acting-for", &org1),
            ],
            Some(json!({"input": {"facility": facility_id, "organization": org1}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    let start_etag = etag_of(&headers);

    // The facility moves where the member holds no membership, so the
    // admitting row can no longer be read for it.
    let (s, headers, current) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{facility_id}?accessProfile=steward"),
            &steward,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{current}");
    let (s, _, moved) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/facilities/{facility_id}?accessProfile=steward"),
            &steward,
            &[
                ("idempotency-key", "hl-move"),
                ("if-match", &etag_of(&headers)),
            ],
            Some(json!([{"op": "replace", "path": "/data/organization", "value": org3}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{moved}");

    // Without the header the request is concealed like every other request
    // naming the wrong party, not answered from the lock probe.
    let (s, _, refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &member,
            &[("idempotency-key", "hl-submit"), ("if-match", &start_etag)],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{refused}");
    assert_eq!(refused["code"], "resource.not-found");

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_no_party_checks_target_visibility_before_refusing() {
    let fixture = ActingForFixture::create_with(member_rebase_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-et", "membership:use");
    let org_a = fixture
        .create_org_with_owner(&steward, "ET Org A", Some("member-et"), "et-org-a")
        .await;
    let org_b = fixture
        .create_org_with_owner(&steward, "ET Org B", Some("member-et"), "et-org-b")
        .await;
    for (org, key) in [(&org_a, "et-mem-a"), (&org_b, "et-mem-b")] {
        fixture
            .create_membership(&steward, org, "member-et", true, None, None, key)
            .await;
    }
    // Started without the header, the Proposal records no party.
    let (s, start_headers, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[("idempotency-key", "et-start")],
            Some(json!({"input": {"organization": org_a, "label": "Unbound"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    assert!(started.get("actingFor").is_none(), "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    // Both memberships are current, but only A can see the draft's target.
    for (party, status, code) in [
        (&org_b, StatusCode::NOT_FOUND, "resource.not-found"),
        (
            &org_a,
            StatusCode::BAD_REQUEST,
            "request.acting-for-not-applicable",
        ),
    ] {
        let (s, headers, refused) = fixture
            .send(
                Method::GET,
                &format!("/v1/proposals/{id}?accessProfile=member"),
                &member,
                &[("registry-acting-for", party)],
                None,
            )
            .await;
        assert_eq!(s, status, "{refused}");
        assert_eq!(refused["code"], code);
        assert!(headers.get("etag").is_none());
        for operation in ["edit", "rebase"] {
            let (s, _, refused) = fixture
                .send(
                    Method::POST,
                    &format!("/v1/proposals/{id}/{operation}?accessProfile=member"),
                    &member,
                    &[
                        ("registry-acting-for", party),
                        ("if-match", &etag_of(&start_headers)),
                        ("idempotency-key", &format!("et-{operation}-{party}")),
                    ],
                    Some(json!({"input": {"organization": party, "label": "Edited"}})),
                )
                .await;
            assert_eq!(s, status, "{operation}: {refused}");
            assert_eq!(refused["code"], code);
        }
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_get_conceals_a_mixed_grant_after_route_admission() {
    let mut project = acting_for_project();
    // The member's propose-move Get admits the header at the route-wide check.
    let grant = &mut project["accessProfiles"]["member"]["permissions"]["proposals"][0];
    assert_eq!(grant["action"], "propose-facility");
    let organization = grant["targets"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|target| target["recordType"] == "organization")
        .unwrap();
    organization["rowBoundaries"] = json!([{"field":"owner","claim":"sub","operator":"equals"}]);
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-lc", "membership:use");
    let org = fixture
        .create_org_with_owner(&steward, "LC Org", Some("member-lc"), "lc-org")
        .await;
    fixture
        .create_membership(&steward, &org, "member-lc", true, None, None, "lc-mem")
        .await;
    let party = ("registry-acting-for", org.as_str());
    let (s, _, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[("idempotency-key", "lc-start")],
            Some(json!({"input": {"organization": org, "label": "Draft"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    let id = started["id"].as_str().unwrap();
    let missing = Uuid::new_v4().to_string();
    let trace = (
        "traceparent",
        "00-11111111111111111111111111111111-00f067aa0ba902b7-01",
    );
    for (profile, token, status, code) in [
        (
            "member",
            &member,
            StatusCode::NOT_FOUND,
            "resource.not-found",
        ),
        (
            "steward",
            &steward,
            StatusCode::BAD_REQUEST,
            "request.acting-for-not-applicable",
        ),
    ] {
        let get = async |proposal: &str| {
            let path = format!("/v1/proposals/{proposal}?accessProfile={profile}");
            let (s, _, body) = fixture
                .send(Method::GET, &path, token, &[party, trace], None)
                .await;
            assert_eq!(s, status, "{profile}: {body}");
            assert_eq!(body["code"], code);
            body
        };
        assert_eq!(get(id).await, get(&missing).await);
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_proposal_without_a_party_requires_headerless_requests() {
    let fixture = ActingForFixture::create().await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-np", "membership:use");
    let org = fixture
        .create_org_with_owner(&steward, "NP Org", Some("member-np"), "np-org")
        .await;
    fixture
        .create_membership(&steward, &org, "member-np", true, None, None, "np-mem")
        .await;
    let (s, _, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[("idempotency-key", "np-start")],
            Some(json!({"input": {"organization": org, "label": "Draft"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    assert!(started.get("actingFor").is_none(), "{started}");
    let id = started["id"].as_str().unwrap();
    let party = ("registry-acting-for", org.as_str());
    for (method, route) in [
        (Method::GET, "messages"),
        (Method::PATCH, "attachments/support"),
    ] {
        let before = fixture.audit_capture.entries().len();
        let (s, _, refused) = fixture
            .send(
                method,
                &format!("/v1/proposals/{id}/{route}?accessProfile=member"),
                &member,
                &[party],
                None,
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{route}: {refused}");
        assert_eq!(refused["code"], "request.acting-for-not-applicable");
        assert!(fixture.audit_capture.entries().len() > before);
        fixture.assert_party_refusal();
    }
    for headers in [&[party][..], &[]] {
        let (s, _, listed) = fixture
            .send(
                Method::GET,
                "/v1/proposals?accessProfile=member",
                &member,
                headers,
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{listed}");
        let items = listed["items"].as_array().unwrap();
        if headers.is_empty() {
            assert_eq!(items.len(), 1, "{listed}");
            assert_eq!(items[0]["id"], id);
        } else {
            assert!(items.is_empty(), "{listed}");
        }
    }

    let path = format!("/v1/proposals/{id}?accessProfile=member");
    let other = fixture.token("other-np", "membership:use");
    fixture
        .create_membership(&steward, &org, "other-np", true, None, None, "np-other")
        .await;
    let (s, _, hidden) = fixture
        .send(Method::GET, &path, &other, &[party], None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{hidden}");
    assert_eq!(hidden["code"], "resource.not-found");
    let (s, _, refused) = fixture
        .send(Method::GET, &path, &member, &[party], None)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["code"], "request.acting-for-not-applicable");
    fixture.assert_party_refusal();
    let (s, headers, got) = fixture.send(Method::GET, &path, &member, &[], None).await;
    assert_eq!(s, StatusCode::OK, "{got}");

    let transition = async |operation: &str, etag: String, body: Value| {
        let path = format!("/v1/proposals/{id}/{operation}?accessProfile=member");
        let (s, _, refused) = fixture
            .send(
                Method::POST,
                &path,
                &member,
                &[
                    ("idempotency-key", &format!("np-{operation}-party")),
                    ("if-match", &etag),
                    party,
                ],
                Some(body.clone()),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{operation}: {refused}");
        assert_eq!(refused["code"], "request.acting-for-not-applicable");
        fixture.assert_party_refusal();
        let (s, headers, result) = fixture
            .send(
                Method::POST,
                &path,
                &member,
                &[
                    ("idempotency-key", &format!("np-{operation}")),
                    ("if-match", &etag),
                ],
                Some(body),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{operation}: {result}");
        assert!(result.get("actingFor").is_none(), "{result}");
        (headers, result)
    };
    let (edited, _) = transition(
        "edit",
        etag_of(&headers),
        json!({"input": {"organization": org, "label": "Edited"}}),
    )
    .await;
    let (headers, submitted) = transition("submit", etag_of(&edited), json!({})).await;
    transition(
        "apply",
        etag_of(&headers),
        json!({
            "submissionVersion": submitted["submissionVersion"],
            "effectDigest": submitted["effectDigest"]
        }),
    )
    .await;
    fixture.database.cleanup().await;
}

fn partyless_member_project() -> Value {
    let mut project = acting_for_project();
    // A profile whose Proposal entry names no `party` but whose targets are
    // bounded by the membership source: it governs the drafting caller too.
    let mut profile = project["accessProfiles"]["member"].clone();
    profile["requiredScopes"] = json!(["membership:partyless"]);
    for grant in profile["permissions"]["proposals"].as_array_mut().unwrap() {
        grant.as_object_mut().unwrap().remove("party");
    }
    project["accessProfiles"]["member-partyless"] = profile;
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!("member-partyless"));
    project
}

#[tokio::test]
async fn real_postgres_acting_for_membership_bounded_grant_without_party_needs_the_recorded_party()
{
    let fixture = ActingForFixture::create_with(partyless_member_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-pl", "membership:partyless");
    let org_a = fixture
        .create_org_with_owner(&steward, "PL Org A", Some("member-pl"), "pl-org-a")
        .await;
    let org_b = fixture
        .create_org_with_owner(&steward, "PL Org B", Some("member-pl"), "pl-org-b")
        .await;
    for (org, key) in [(&org_a, "pl-mem-a"), (&org_b, "pl-mem-b")] {
        fixture
            .create_membership(&steward, org, "member-pl", true, None, None, key)
            .await;
    }
    let profile = "accessProfile=member-partyless";
    let (s, headers, started) = fixture
        .send(
            Method::POST,
            &format!("/v1/actions/propose-facility/proposals?{profile}"),
            &member,
            &[
                ("idempotency-key", "pl-start"),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({"input": {"organization": org_a, "label": "Party A Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    assert_eq!(started["actingFor"], org_a);
    let id = started["id"].as_str().unwrap().to_owned();
    let start_etag = etag_of(&headers);

    // Without the header the Proposal is concealed on every operation.
    let (s, headers, hidden) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?{profile}"),
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{hidden}");
    assert_eq!(hidden["code"], "resource.not-found");
    assert!(headers.get("etag").is_none());
    let edit_to_b = json!({"input": {"organization": org_b, "label": "Moved to B"}});
    let (s, _, edit_refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/edit?{profile}"),
            &member,
            &[
                ("idempotency-key", "pl-edit-none"),
                ("if-match", &start_etag),
            ],
            Some(edit_to_b),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{edit_refused}");
    assert_eq!(edit_refused["code"], "resource.not-found");
    let (s, _, submit_refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?{profile}"),
            &member,
            &[
                ("idempotency-key", "pl-submit-none"),
                ("if-match", &start_etag),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{submit_refused}");
    assert_eq!(submit_refused["code"], "resource.not-found");

    // With the header for A, edit and submit succeed; Apply without it is refused.
    let (s, _, edited) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/edit?{profile}"),
            &member,
            &[
                ("idempotency-key", "pl-edit-a"),
                ("if-match", &start_etag),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({"input": {"organization": org_a, "label": "Edited for A"}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{edited}");
    let (s, headers, got) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?{profile}"),
            &member,
            &[("registry-acting-for", &org_a)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{got}");
    let (s, submit_headers, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?{profile}"),
            &member,
            &[
                ("idempotency-key", "pl-submit-a"),
                ("if-match", &etag_of(&headers)),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{submitted}");
    let (s, _, apply_refused) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/apply?{profile}"),
            &member,
            &[
                ("idempotency-key", "pl-apply-none"),
                ("if-match", &etag_of(&submit_headers)),
            ],
            Some(json!({
                "submissionVersion": submitted["submissionVersion"],
                "effectDigest": submitted["effectDigest"]
            })),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{apply_refused}");
    assert_eq!(apply_refused["code"], "resource.not-found");

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn real_postgres_acting_for_subject_needs_the_recorded_party_and_current_membership() {
    let mut project = acting_for_project();
    project["actions"]["propose-facility"]["execution"]["proposal"]["subject"] =
        json!({"input": "organization", "field": "owner"});
    let owner = &mut project["accessProfiles"]["member"]["permissions"]["proposals"][0];
    owner["submitsFor"] = json!("anyone");
    // Give the subject a profile with no owner grant, even at route admission.
    project["accessProfiles"]["member-no-prov"]["permissions"]["proposals"] = json!([{
        "action": "propose-facility", "party": "subject", "operations": ["get", "cancel"],
        "readableInputs": ["label"], "targets": owner["targets"]
    }]);
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let filer = fixture.token("filer", "membership:use");
    let subject = fixture.token("subject", "membership:no-prov");
    let party = fixture
        .create_org_with_owner(&steward, "Party", Some("subject"), "party")
        .await;
    let other = fixture.create_org(&steward, "Other", "other").await;
    fixture
        .create_membership(&steward, &party, "filer", true, None, None, "filer-member")
        .await;
    let (membership, revision) = fixture
        .create_membership(&steward, &party, "subject", true, None, None, "subject-a")
        .await;
    fixture
        .create_membership(&steward, &other, "subject", true, None, None, "subject-b")
        .await;

    let acting_for = ("registry-acting-for", party.as_str());
    let (status, headers, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &filer,
            &[acting_for, ("idempotency-key", "subject-start")],
            Some(json!({"input": {"organization": party, "label": "Clinic"}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{started}");
    assert_eq!(started["actingFor"], party);
    let id = started["id"].as_str().unwrap();
    let (status, _, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &filer,
            &[
                acting_for,
                ("if-match", &etag_of(&headers)),
                ("idempotency-key", "subject-submit"),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{submitted}");

    let get = async |headers: &[(&str, &str)]| {
        fixture
            .send(
                Method::GET,
                &format!("/v1/proposals/{id}?accessProfile=member-no-prov"),
                &subject,
                headers,
                None,
            )
            .await
    };
    let (status, headers, got) = get(&[acting_for]).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert_eq!(got["partyRole"], "subject");
    assert_eq!(got["actingFor"], party);
    assert_eq!(got["input"], json!({"label": "Clinic"}));
    let etag = etag_of(&headers);
    let cancel = async |party_headers: &[(&str, &str)]| {
        let mut headers = vec![
            ("if-match", etag.as_str()),
            ("idempotency-key", "subject-cancel"),
        ];
        headers.extend_from_slice(party_headers);
        fixture
            .send(
                Method::POST,
                &format!("/v1/proposals/{id}/cancel?accessProfile=member-no-prov"),
                &subject,
                &headers,
                Some(json!({})),
            )
            .await
    };
    let refused = async |headers: &[(&str, &str)], expected: StatusCode, code: &str| {
        for (status, response, body) in [get(headers).await, cancel(headers).await] {
            assert_eq!(status, expected, "{body}");
            assert_eq!(body["code"], code, "{body}");
            assert!(response.get("etag").is_none());
        }
    };
    // Both memberships are current. Only the party recorded at Start admits the subject.
    refused(&[], StatusCode::NOT_FOUND, "resource.not-found").await;
    refused(
        &[("registry-acting-for", &other)],
        StatusCode::NOT_FOUND,
        "resource.not-found",
    )
    .await;

    let set_active = async |active: bool, revision: &str, key: &str| {
        let (status, headers, body) = fixture
            .send(
                Method::PATCH,
                &format!("/v1/records/memberships/{membership}?accessProfile=steward"),
                &steward,
                &[("idempotency-key", key), ("if-match", revision)],
                Some(json!([{"op": "replace", "path": "/data/active", "value": active}])),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        etag_of(&headers)
    };
    let revoked = set_active(false, &revision, "revoke-subject").await;
    refused(&[acting_for], StatusCode::FORBIDDEN, "acting-for.not-held").await;
    assert!(fixture
        .committed("proposals.propose-facility.cancel")
        .is_empty());

    // The refusals left the original subject ETag and cancellation key usable.
    set_active(true, &revoked, "restore-subject").await;
    let (status, _, cancelled) = cancel(&[acting_for]).await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["state"], "cancelled");
    assert_eq!(cancelled["partyRole"], "subject");
    assert_eq!(
        fixture.committed("proposals.propose-facility.cancel").len(),
        1
    );
    fixture.database.cleanup().await;
}

/// A profile whose Start grant on `propose-facility` is membership-bounded
/// while its Proposal entry has no `party`, holds `rebase`, and bounds its
/// targets without any membership source.
fn split_rebaser_project(proposal_targets: Value) -> Value {
    let mut project = acting_for_project();
    // The owner-role member entry also holds rebase, for the with-header case.
    project["accessProfiles"]["member"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|grant| grant["action"] == "propose-facility")
        .for_each(|grant| {
            grant["operations"]
                .as_array_mut()
                .unwrap()
                .push(json!("rebase"))
        });
    let mut profile = project["accessProfiles"]["member"].clone();
    profile["requiredScopes"] = json!(["membership:rebaser"]);
    let grant = profile["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|grant| grant["action"] == "propose-facility")
        .expect("member proposal grant");
    // The clone already holds rebase from the member entry above.
    grant.as_object_mut().unwrap().remove("party");
    grant["targets"] = proposal_targets;
    project["accessProfiles"]["member-rebaser"] = profile;
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!("member-rebaser"));
    project
}

fn split_rebaser_variants() -> Vec<(&'static str, Value)> {
    vec![
        (
            "unrestricted",
            json!([
                {"recordType": "facility", "rowBoundaries": "unrestricted"},
                {"recordType": "organization", "rowBoundaries": "unrestricted"}
            ]),
        ),
        (
            "claim",
            json!([
                {"recordType": "facility", "rowBoundaries":
                    [{"field": "organization", "claim": "organization", "operator": "in"}]},
                {"recordType": "organization", "rowBoundaries":
                    [{"field": "owner", "claim": "sub", "operator": "equals"}]}
            ]),
        ),
        (
            "fixed value",
            json!([
                {"recordType": "facility", "rowBoundaries":
                    [{"field": "label", "operator": "equals", "value": "open"}]},
                {"recordType": "organization", "rowBoundaries": "unrestricted"}
            ]),
        ),
    ]
}

#[test]
fn a_membership_bounded_start_grant_beside_an_unbounded_partyless_rebase_entry_compiles() {
    for (variant, targets) in split_rebaser_variants() {
        let bytes = serde_json::to_vec(&split_rebaser_project(targets)).unwrap();
        let compiled = compile_project(
            &parse_project_json(&bytes).unwrap(),
            &[],
            CompileProfile::Production,
        );
        assert!(
            compiled.is_ok(),
            "{variant}: {:?}",
            compiled.err().map(|error| error.to_string())
        );
    }
}

#[tokio::test]
async fn real_postgres_acting_for_headerless_rebase_cannot_move_a_party_recorded_proposal() {
    let (_, targets) = split_rebaser_variants().remove(0);
    let fixture = ActingForFixture::create_with(split_rebaser_project(targets)).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-rb", "membership:rebaser membership:use");
    let org_a = fixture
        .create_org_with_owner(&steward, "RB Org A", Some("member-rb"), "rb-org-a")
        .await;
    let org_b = fixture
        .create_org_with_owner(&steward, "RB Org B", Some("member-rb"), "rb-org-b")
        .await;
    for (org, key) in [(&org_a, "rb-mem-a"), (&org_b, "rb-mem-b")] {
        fixture
            .create_membership(&steward, org, "member-rb", true, None, None, key)
            .await;
    }
    let start = |key: &'static str, profile: &'static str| {
        let member = member.clone();
        let org_a = org_a.clone();
        let fixture = &fixture;
        async move {
            let (s, _, started) = fixture
                .send(
                    Method::POST,
                    &format!("/v1/actions/propose-facility/proposals?accessProfile={profile}"),
                    &member,
                    &[("idempotency-key", key), ("registry-acting-for", &org_a)],
                    Some(json!({"input": {"organization": org_a, "label": "Party A Clinic"}})),
                )
                .await;
            assert_eq!(s, StatusCode::CREATED, "{started}");
            assert_eq!(started["actingFor"], org_a);
            started["id"].as_str().unwrap().to_owned()
        }
    };
    let rebase_as = |profile: &'static str,
                     id: String,
                     key: &'static str,
                     organization: String,
                     party: Option<String>| {
        let member = member.clone();
        let fixture = &fixture;
        async move {
            let mut get_headers = Vec::new();
            if let Some(party) = party.as_deref() {
                get_headers.push(("registry-acting-for", party));
            }
            let (s, headers, got) = fixture
                .send(
                    Method::GET,
                    &format!("/v1/proposals/{id}?accessProfile={profile}"),
                    &member,
                    &get_headers,
                    None,
                )
                .await;
            if s != StatusCode::OK {
                return (s, headers, got);
            }
            let etag = etag_of(&headers);
            let mut post_headers = vec![("idempotency-key", key), ("if-match", etag.as_str())];
            if let Some(party) = party.as_deref() {
                post_headers.push(("registry-acting-for", party));
            }
            fixture
                .send(
                    Method::POST,
                    &format!("/v1/proposals/{id}/rebase?accessProfile={profile}"),
                    &member,
                    &post_headers,
                    Some(json!({"input": {"organization": organization, "label": "Rebased"}})),
                )
                .await
        }
    };

    // Started for A through the split profile, read headerless through its
    // entry (which acts in its own right).
    let rebaser = "member-rebaser";
    let id = start("rb-start", rebaser).await;
    // Without the header, the Start authority that admits the replacement
    // target names no party, so a rebase onto B is concealed.
    let (s, _, refused) = rebase_as(rebaser, id.clone(), "rb-none-b", org_b.clone(), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{refused}");
    assert_eq!(refused["code"], "resource.not-found");
    // The entry has no membership boundary, so it cannot be narrowed to a
    // named party either: with the header the Proposal stays concealed.
    let (s, _, refused) = rebase_as(
        rebaser,
        id.clone(),
        "rb-a-a",
        org_a.clone(),
        Some(org_a.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{refused}");
    assert_eq!(refused["code"], "resource.not-found");

    // Both Start and Rebase check the organization reference under party A.
    let (s, _, started_b) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "rb-start-b"),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({"input": {"organization": org_b, "label": "Party A Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{started_b}");
    assert_eq!(started_b["code"], "precondition.failed");
    let owned = start("rb-start-owned", "member").await;
    let (s, _, moved) = rebase_as(
        "member",
        owned.clone(),
        "rb-owned-b",
        org_b.clone(),
        Some(org_a.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{moved}");
    assert_eq!(moved["code"], "precondition.failed");
    let (s, _, rebased) = rebase_as(
        "member",
        owned.clone(),
        "rb-owned-a",
        org_a.clone(),
        Some(org_a.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{rebased}");
    assert_eq!(
        rebased["input"]["organization"],
        org_a.as_str(),
        "{rebased}"
    );
    assert_eq!(rebased["actingFor"], org_a.as_str(), "{rebased}");

    fixture.database.cleanup().await;
}

/// A project in which the member may also rebase `propose-facility`.
fn member_rebase_project() -> Value {
    let mut project = acting_for_project();
    project["accessProfiles"]["member"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .filter(|grant| grant["action"] == "propose-facility")
        .for_each(|grant| {
            grant["operations"]
                .as_array_mut()
                .unwrap()
                .push(json!("rebase"))
        });
    project
}

/// The organization reference must be visible to the named party or, without
/// a header, through one of the caller's memberships.
#[tokio::test]
async fn real_postgres_acting_for_create_keyed_to_another_party_is_refused_before_apply() {
    let fixture = ActingForFixture::create_with(member_rebase_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-ck", "membership:use");
    let org_a = fixture
        .create_org_with_owner(&steward, "CK Org A", Some("member-ck"), "ck-org-a")
        .await;
    let org_b = fixture
        .create_org_with_owner(&steward, "CK Org B", Some("member-ck"), "ck-org-b")
        .await;
    let org_c = fixture
        .create_org_with_owner(&steward, "CK Org C", Some("member-ck"), "ck-org-c")
        .await;
    for (org, key) in [(&org_a, "ck-mem-a"), (&org_b, "ck-mem-b")] {
        fixture
            .create_membership(&steward, org, "member-ck", true, None, None, key)
            .await;
    }
    let start = |key: &'static str, organization: String, party: Option<String>| {
        let member = member.clone();
        let fixture = &fixture;
        async move {
            let mut headers = vec![("idempotency-key", key)];
            if let Some(party) = party.as_deref() {
                headers.push(("registry-acting-for", party));
            }
            let (s, h, started) = fixture
                .send(
                    Method::POST,
                    "/v1/actions/propose-facility/proposals?accessProfile=member",
                    &member,
                    &headers,
                    Some(json!({"input": {"organization": organization, "label": "Keyed"}})),
                )
                .await;
            (s, h, started)
        }
    };
    let member_send = |method: Method,
                       path: String,
                       key: &'static str,
                       etag: Option<String>,
                       party: Option<String>,
                       body: Option<Value>| {
        let member = member.clone();
        let fixture = &fixture;
        async move {
            let mut headers = vec![("idempotency-key", key)];
            if let Some(etag) = etag.as_deref() {
                headers.push(("if-match", etag));
            }
            if let Some(party) = party.as_deref() {
                headers.push(("registry-acting-for", party));
            }
            fixture.send(method, &path, &member, &headers, body).await
        }
    };
    let member_etag = |id: String, party: Option<String>| {
        let member = member.clone();
        let fixture = &fixture;
        async move {
            let mut headers = Vec::new();
            if let Some(party) = party.as_deref() {
                headers.push(("registry-acting-for", party));
            }
            let (s, h, got) = fixture
                .send(
                    Method::GET,
                    &format!("/v1/proposals/{id}?accessProfile=member"),
                    &member,
                    &headers,
                    None,
                )
                .await;
            assert_eq!(s, StatusCode::OK, "{got}");
            etag_of(&h)
        }
    };

    // Immediate Action: refused at write time.
    let (s, _, refused) = member_send(
        Method::POST,
        "/v1/actions/register-facility?accessProfile=member".into(),
        "ck-act",
        None,
        Some(org_a.clone()),
        Some(json!({"input": {"organization": org_b, "label": "Keyed"}})),
    )
    .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");

    // Start checks the existing organization before creating a draft.
    let (s, _, refused) = start("ck-start-b", org_b.clone(), Some(org_a.clone())).await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");
    let (s, _, refused) = start("ck-start-c", org_c, None).await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");

    // Without review, a submitted Proposal is not in a status that allows
    // changing a submission, so a Rebase is refused with 412 before any key
    // is read: its key cannot change after Submit in this fixture.
    let (s, headers, started) = start("ck-start-a", org_a.clone(), Some(org_a.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    let etag = etag_of(&headers);
    let (s, _, submitted) = member_send(
        Method::POST,
        format!("/v1/proposals/{id}/submit?accessProfile=member"),
        "ck-submit-a",
        Some(etag),
        Some(org_a.clone()),
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{submitted}");
    let etag = member_etag(id.clone(), Some(org_a.clone())).await;
    let (s, _, refused) = member_send(
        Method::POST,
        format!("/v1/proposals/{id}/rebase?accessProfile=member"),
        "ck-rebase-b",
        Some(etag),
        Some(org_a.clone()),
        Some(json!({"input": {"organization": org_b, "label": "Keyed"}})),
    )
    .await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");

    fixture.database.cleanup().await;
}

/// The immediate Action and manual Proposal write a membership-bounded
/// facility and a claim-bounded organization (`owner == sub`). The automatic
/// Proposal uses the membership boundaries of `propose-facility`. The steward
/// reads both histories and may apply the manual Proposal in its own right.
fn mixed_target_project() -> Value {
    let mut project = acting_for_project();
    let touch = json!({
        "execution": {"mode": "immediate"},
        "inputs": [
            {"id": "facility", "type": "reference", "target": "facility", "required": true,
             "classification": "internal"},
            {"id": "organization", "type": "reference", "target": "organization",
             "required": true, "classification": "internal"},
            {"id": "label", "type": "string", "maximumLength": 80, "required": true,
             "classification": "internal"}
        ],
        "plan": {"type": "fixed", "effects": [
            {"id": "touch-facility", "target": {"fromInput": "facility"}, "operation": "patch",
             "set": {"label": {"fromInput": "label"}}},
            {"id": "touch-organization", "target": {"fromInput": "organization"},
             "operation": "patch", "set": {"name": {"fromInput": "label"}}}
        ]}
    });
    let mut proposal = touch.clone();
    proposal["execution"] = json!({"mode": "proposal", "proposal": {
        "review": {"type": "none"}, "application": {"mode": "manual"},
        "retention": {"mode": "operator-erase"}
    }});
    let mut automatic = project["actions"]["propose-facility"].clone();
    automatic["execution"]["proposal"]["application"] =
        json!({"mode": "automatic", "maximumAttempts": 3});
    automatic["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("messages");
    automatic["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("attachments");
    project["actions"]["touch-pair"] = touch;
    project["actions"]["propose-touch"] = proposal;
    project["actions"]["propose-facility-auto"] = automatic;
    let targets = json!([
        {"recordType": "facility",
         "rowBoundaries": [{"field": "organization", "membership": "membership"}]},
        {"recordType": "organization",
         "rowBoundaries": [{"field": "owner", "claim": "sub", "operator": "equals"}]}
    ]);
    let facility_targets = project["accessProfiles"]["member"]["permissions"]["proposals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| grant["action"] == "propose-facility")
        .unwrap()["targets"]
        .clone();
    let member = &mut project["accessProfiles"]["member"]["permissions"];
    let actions = member["actions"].as_array_mut().unwrap();
    actions.push(
        json!({"action": "touch-pair", "operations": ["invoke"], "targets": targets,
        "results": ["touch-facility", "touch-organization"]}),
    );
    actions.push(json!({"action": "propose-touch", "operations": ["start"], "targets": targets}));
    actions.push(
        json!({"action": "propose-facility-auto", "operations": ["start"],
        "targets": facility_targets}),
    );
    let proposals = member["proposals"].as_array_mut().unwrap();
    proposals.push(json!({"action": "propose-touch", "party": "owner",
        "operations": ["get", "list", "edit", "submit", "cancel", "apply"],
        "readableInputs": ["facility", "organization", "label"], "targets": targets}));
    proposals.push(json!({"action": "propose-facility-auto", "party": "owner",
        "operations": ["get", "list", "edit", "submit", "cancel"],
        "readableInputs": ["organization", "label"], "targets": facility_targets}));
    let steward = &mut project["accessProfiles"]["steward"]["permissions"];
    steward["proposals"].as_array_mut().unwrap().push(json!({
        "action": "propose-touch", "operations": ["get", "apply"],
        "targets": [
            {"recordType": "facility", "rowBoundaries": "unrestricted"},
            {"recordType": "organization", "rowBoundaries": "unrestricted"}
        ]
    }));
    for record_type in ["organization", "facility"] {
        let grant = steward["records"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["recordType"] == record_type)
            .unwrap();
        grant["operations"]
            .as_array_mut()
            .unwrap()
            .push(json!("revisions"));
        grant["revisionAccess"] = json!(true);
        grant["provenanceFields"] = json!(["actingFor"]);
    }
    project
}

impl ActingForFixture {
    /// The newest revision of a record as the steward reads it, after
    /// checking how many revisions the record has. Revisions are listed
    /// newest first.
    async fn newest_revision(
        &self,
        steward: &str,
        collection: &str,
        id: &str,
        count: usize,
    ) -> Value {
        let (s, _, revisions) = self
            .send(
                Method::GET,
                &format!("/v1/records/{collection}/{id}/revisions?accessProfile=steward"),
                steward,
                &[],
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{revisions}");
        let items = revisions["items"].as_array().unwrap();
        assert_eq!(items.len(), count, "{revisions}");
        assert_eq!(items[0]["revisionId"], count.to_string(), "{revisions}");
        items[0].clone()
    }

    /// The change context stored on the commit that wrote a record's newest
    /// revision, read from the database rather than through an access
    /// profile.
    async fn stored_change_context(&self, record_id: &str) -> Value {
        let record_id = Uuid::parse_str(record_id).unwrap();
        let (client, task) = self.database.connect_migration().await;
        let row = client
            .query_one(
                "SELECT c.change_context
                   FROM registry_internal.registry_revision_commit_members AS m
                   JOIN registry_internal.registry_revision_commits AS c
                     USING (commit_position)
                  WHERE m.record_id = $1
                  ORDER BY m.record_revision DESC
                  LIMIT 1",
                &[&record_id],
            )
            .await
            .unwrap();
        task.abort();
        row.get::<_, Option<Vec<u8>>>(0)
            .map_or(Value::Null, |bytes| serde_json::from_slice(&bytes).unwrap())
    }

    fn assert_party_refusal(&self) {
        let entries = self.audit_capture.entries();
        let record = &entries.last().unwrap()["record"];
        assert!(
            record["phase"] == "refusal" || record["outcome"] == "refused",
            "{record}"
        );
        assert!(record["actingForReference"].is_string(), "{record}");
        assert!(record.get("memberships").is_none(), "{record}");
    }

    /// The committed terminal audit records for one operation.
    fn committed(&self, operation: &str) -> Vec<Value> {
        self.audit_capture
            .entries()
            .into_iter()
            .filter(|entry| {
                entry["record"]["phase"] == "terminal"
                    && entry["record"]["outcome"] == "committed"
                    && entry["record"]["operationId"] == operation
            })
            .map(|entry| entry["record"].clone())
            .collect()
    }
}

/// The facility is membership-bounded but the organization is claim-bounded.
/// The grant can change both only without a named party.
#[tokio::test]
async fn real_postgres_acting_for_mixed_target_grant_refuses_action_and_proposal_start_only_with_header(
) {
    let fixture = ActingForFixture::create_with(mixed_target_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-mx", "membership:use");
    let org_a = fixture
        .create_org_with_owner(&steward, "MX Org A", Some("member-mx"), "mx-org-a")
        .await;
    // Owned by the caller, so the claim admits it, but the caller holds no
    // membership for it: it is not party A.
    let org_z = fixture
        .create_org_with_owner(&steward, "MX Org Z", Some("member-mx"), "mx-org-z")
        .await;
    fixture
        .create_membership(&steward, &org_a, "member-mx", true, None, None, "mx-mem-a")
        .await;
    let (s, _, facility) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "mx-fac"),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({"data": {"organization": org_a, "label": "MX Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{facility}");
    let facility = facility["data"]["recordId"].as_str().unwrap().to_owned();
    let input = json!({"facility": facility, "organization": org_z, "label": "MX Act"});
    let condition_input = json!({"input": {"facility": facility, "organization": org_z}});
    let conditions_path = "/v1/actions/touch-pair/target-conditions?accessProfile=member";
    let (s, _, conditions) = fixture
        .send(
            Method::POST,
            conditions_path,
            &member,
            &[],
            Some(condition_input.clone()),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{conditions}");
    let action_path = "/v1/actions/touch-pair?accessProfile=member";
    let action_body = json!({"input": input, "preconditions": conditions["preconditions"]});
    let start_path = "/v1/actions/propose-touch/proposals?accessProfile=member";
    for (path, key, body) in [
        (conditions_path, "mx-conditions", condition_input),
        (action_path, "mx-act-party", action_body.clone()),
        (start_path, "mx-start-party", json!({"input": input})),
    ] {
        let (s, _, refused) = fixture
            .send(
                Method::POST,
                path,
                &member,
                &[("idempotency-key", key), ("registry-acting-for", &org_a)],
                Some(body),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{path}: {refused}");
        assert_eq!(refused["code"], "request.acting-for-not-applicable");
    }
    fixture
        .newest_revision(&steward, "facilities", &facility, 1)
        .await;
    fixture
        .newest_revision(&steward, "organizations", &org_z, 1)
        .await;
    let (client, task) = fixture.database.connect_migration().await;
    let drafts: i64 = client
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_state",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    task.abort();
    assert_eq!(drafts, 0);
    assert!(fixture.committed("actions.touch-pair.invoke").is_empty());

    let (s, _, receipt) = fixture
        .send(
            Method::POST,
            action_path,
            &member,
            &[("idempotency-key", "mx-act")],
            Some(action_body),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{receipt}");
    assert!(receipt.get("actingFor").is_none(), "{receipt}");
    for (collection, id, field) in [
        ("facilities", &facility, "label"),
        ("organizations", &org_z, "name"),
    ] {
        assert_eq!(fixture.stored_change_context(id).await, Value::Null, "{id}");
        let newest = fixture.newest_revision(&steward, collection, id, 2).await;
        assert_eq!(newest["domainData"][field], "MX Act", "{newest}");
        assert!(newest.get("changeContext").is_none(), "{newest}");
    }
    let [invoked] = fixture
        .committed("actions.touch-pair.invoke")
        .try_into()
        .unwrap();
    assert!(invoked.get("actingForReference").is_none(), "{invoked}");
    let memberships = invoked["memberships"].as_array().unwrap();
    assert_eq!(memberships.len(), 1, "{invoked}");
    assert_eq!(memberships[0]["recordType"], "membership", "{invoked}");

    // A headerless Proposal can be applied by either the member or the steward.
    for (round, applier, revisions) in [("m", "member", 3), ("s", "steward", 4)] {
        let label = format!("MX Proposal {round}");
        let start_key = format!("mx-start-{round}");
        let (s, h, started) = fixture
            .send(
                Method::POST,
                start_path,
                &member,
                &[("idempotency-key", &start_key)],
                Some(
                    json!({"input": {"facility": facility, "organization": org_z, "label": label}}),
                ),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{started}");
        let id = started["id"].as_str().unwrap().to_owned();
        let submit_key = format!("mx-submit-{round}");
        let (s, _, submitted) = fixture
            .send(
                Method::POST,
                &format!("/v1/proposals/{id}/submit?accessProfile=member"),
                &member,
                &[("idempotency-key", &submit_key), ("if-match", &etag_of(&h))],
                Some(json!({})),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{submitted}");
        let token = if applier == "member" {
            &member
        } else {
            &steward
        };
        let (s, h, got) = fixture
            .send(
                Method::GET,
                &format!("/v1/proposals/{id}?accessProfile={applier}"),
                token,
                &[],
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{got}");
        let etag = etag_of(&h);
        let apply_key = format!("mx-apply-{round}");
        let headers = [
            ("idempotency-key", apply_key.as_str()),
            ("if-match", etag.as_str()),
        ];
        let (s, _, applied) = fixture
            .send(
                Method::POST,
                &format!("/v1/proposals/{id}/apply?accessProfile={applier}"),
                token,
                &headers,
                Some(json!({
                    "submissionVersion": submitted["submissionVersion"],
                    "effectDigest": submitted["effectDigest"]
                })),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{applied}");
        for (collection, id, field) in [
            ("facilities", &facility, "label"),
            ("organizations", &org_z, "name"),
        ] {
            assert_eq!(fixture.stored_change_context(id).await, Value::Null, "{id}");
            let newest = fixture
                .newest_revision(&steward, collection, id, revisions)
                .await;
            assert_eq!(newest["domainData"][field], label, "{newest}");
            assert!(newest.get("changeContext").is_none(), "{newest}");
        }
    }
    // Both Apply operations commit without a party reference.
    let [by_member, by_steward] = fixture
        .committed("proposals.propose-touch.apply")
        .try_into()
        .unwrap();
    assert!(by_member.get("actingForReference").is_none(), "{by_member}");
    assert_eq!(by_member["memberships"].as_array().unwrap().len(), 1);
    assert!(
        by_steward.get("actingForReference").is_none(),
        "{by_steward}"
    );
    assert!(by_steward["memberships"].is_null(), "{by_steward}");

    fixture.database.cleanup().await;
}

/// The automatic applier is the system. It commits only what Submit froze,
/// and Start checks the organization reference under the named party,
/// so another party's organization never reaches the system. History of what the
/// system applied names the recorded party. Audit of the system Apply
/// carries no party reference and no memberships.
#[tokio::test]
async fn real_postgres_acting_for_system_apply_commits_only_a_submission_that_passed_submit() {
    let fixture = ActingForFixture::create_with(mixed_target_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-sys", "membership:use");
    let org_a = fixture
        .create_org_with_owner(&steward, "Sys Org A", Some("member-sys"), "sys-org-a")
        .await;
    let org_b = fixture
        .create_org_with_owner(&steward, "Sys Org B", Some("member-sys"), "sys-org-b")
        .await;
    for (org, key) in [(&org_a, "sys-mem-a"), (&org_b, "sys-mem-b")] {
        fixture
            .create_membership(&steward, org, "member-sys", true, None, None, key)
            .await;
    }
    let start = async |key: &str, organization: &str| {
        fixture
            .send(
                Method::POST,
                "/v1/actions/propose-facility-auto/proposals?accessProfile=member",
                &member,
                &[("idempotency-key", key), ("registry-acting-for", &org_a)],
                Some(json!({"input": {"organization": organization, "label": key}})),
            )
            .await
    };
    let (s, _, refused) = start("sys-b", &org_b).await;
    assert_eq!(s, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");
    let (s, h, started) = start("sys-a", &org_a).await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    let id = started["id"].as_str().unwrap();
    let (s, _, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "sys-submit-a"),
                ("if-match", &etag_of(&h)),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{submitted}");

    // The worker finds exactly one submission to apply.
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    assert!(!fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());

    let (s, _, applied) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org_a)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{applied}");
    assert_eq!(applied["state"], "applied", "{applied}");

    let created = applied["application"]["resultLinks"][0]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    let newest = fixture
        .newest_revision(&steward, "facilities", &created, 1)
        .await;
    assert_eq!(newest["domainData"]["organization"], org_a, "{newest}");
    assert_eq!(newest["changeContext"]["actingFor"], org_a, "{newest}");
    assert_eq!(
        fixture.stored_change_context(&created).await,
        json!({"actingFor": org_a})
    );

    let [system_apply] = fixture
        .committed("proposals.propose-facility-auto.apply")
        .try_into()
        .unwrap();
    assert!(
        system_apply.get("actingForReference").is_none(),
        "{system_apply}"
    );
    assert!(system_apply["memberships"].is_null(), "{system_apply}");

    fixture.database.cleanup().await;
}

/// The system applier does not recheck the submitter's membership: a
/// submission frozen while the submitter held party A is applied after that
/// membership has expired, and history still names A.
#[tokio::test]
async fn real_postgres_acting_for_system_apply_after_the_submitters_membership_expired() {
    let fixture = ActingForFixture::create_with(mixed_target_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-exp", "membership:use");
    let org_a = fixture
        .create_org_with_owner(&steward, "Exp Org A", Some("member-exp"), "exp-org-a")
        .await;
    let (membership, membership_etag) = fixture
        .create_membership(
            &steward,
            &org_a,
            "member-exp",
            true,
            None,
            Some("2099-01-01T00:00:00Z"),
            "exp-mem-a",
        )
        .await;
    let (s, h, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility-auto/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "exp-start"),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({"input": {"organization": org_a, "label": "exp-facility"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    let (s, _, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "exp-submit"),
                ("if-match", &etag_of(&h)),
                ("registry-acting-for", &org_a),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{submitted}");

    // The membership expires after Submit and before the worker runs.
    let (s, _, expired) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/memberships/{membership}?accessProfile=steward"),
            &steward,
            &[("idempotency-key", "exp-expire"), ("if-match", &membership_etag)],
            Some(json!([{"op": "replace", "path": "/data/validUntil", "value": "2021-01-01T00:00:00Z"}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{expired}");
    let (s, _, refused) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?accessProfile=member"),
            &member,
            &[("registry-acting-for", &org_a)],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "acting-for.not-held");

    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    assert!(!fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());

    // The newest commit is the system Apply; it created one facility for A.
    let (client, task) = fixture.database.connect_migration().await;
    let row = client
        .query_one(
            "SELECT m.record_id
               FROM registry_internal.registry_revision_commit_members AS m
              ORDER BY m.commit_position DESC
              LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    task.abort();
    let created = row.get::<_, Uuid>(0).to_string();
    let newest = fixture
        .newest_revision(&steward, "facilities", &created, 1)
        .await;
    assert_eq!(newest["domainData"]["label"], "exp-facility", "{newest}");
    assert_eq!(newest["domainData"]["organization"], org_a, "{newest}");
    assert_eq!(newest["changeContext"]["actingFor"], org_a, "{newest}");

    let [system_apply] = fixture
        .committed("proposals.propose-facility-auto.apply")
        .try_into()
        .unwrap();
    assert!(
        system_apply.get("actingForReference").is_none(),
        "{system_apply}"
    );
    assert!(system_apply["memberships"].is_null(), "{system_apply}");

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn automatic_apply_blocks_an_unmapped_precondition_on_the_first_attempt() {
    let fixture = ActingForFixture::create_with(mixed_target_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-sys", "membership:use");
    let org = fixture.create_org(&steward, "Party", "sys-org").await;
    fixture
        .create_membership(&steward, &org, "member-sys", true, None, None, "sys-member")
        .await;
    let (status, headers, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility-auto/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "sys-start"),
                ("registry-acting-for", &org),
            ],
            Some(json!({"input": {"organization": org, "label": "test"}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{started}");
    let id = started["id"].as_str().unwrap();
    let (status, _, submitted) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=member"),
            &member,
            &[
                ("idempotency-key", "sys-submit"),
                ("if-match", &etag_of(&headers)),
                ("registry-acting-for", &org),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{submitted}");

    // Change the grant revision after claim so verify_executor_lease returns
    // PreconditionFailed while the original lease is still live.
    let loaded = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let worker = fixture
        .mutations
        .as_ref()
        .clone()
        .with_automatic_apply_barrier_for_test(loaded.clone(), resume.clone());
    let (client, task) = fixture.database.connect_migration().await;
    let (attempt, ()) = tokio::join!(worker.run_automatic_proposal_once_for_test(), async {
        tokio::time::timeout(Duration::from_secs(5), loaded.notified())
            .await
            .unwrap();
        assert_eq!(
            client
                .execute(
                    "UPDATE registry_internal.registry_proposal_application_jobs
            SET system_grant_revision='sha256:' || repeat('0',64) WHERE state='applying'",
                    &[]
                )
                .await
                .unwrap(),
            1
        );
        resume.notify_one();
    });
    assert!(attempt.unwrap());
    let row = client
        .query_one(
            "SELECT state, last_error_code, attempt_count::int, maximum_attempts::int
        FROM registry_internal.registry_proposal_application_jobs",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "blocked");
    assert_eq!(row.get::<_, String>(1), "application-refused");
    assert_eq!(row.get::<_, i32>(2), 1);
    assert_eq!(row.get::<_, i32>(3), 3);
    task.abort();
    fixture.database.cleanup().await;
}

fn scoped_link_project() -> Value {
    let mut project = mixed_target_project();
    project["recordTypes"]["facility"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"sponsor","type":"reference","target":"organization","classification":"internal"
        }));
    let steward = &mut project["accessProfiles"]["steward"]["permissions"];
    for field in ["readableFields", "writableFields"] {
        steward["records"][2][field]
            .as_array_mut()
            .unwrap()
            .push(json!("sponsor"));
    }
    steward["actions"] = json!([]);
    project["accessProfiles"]["member"]["requiredScopes"] = json!(["membership:use"]);
    for action in ["link-manual", "link-auto", "clear-party"] {
        let automatic = action == "link-auto";
        let application = if automatic {
            json!({"mode":"automatic","maximumAttempts":3})
        } else {
            json!({"mode":"manual"})
        };
        project["actions"][action] = json!({
            "execution":{"mode":"proposal","proposal":{"review":{"type":"none"},
                "application":application,"retention":{"mode":"operator-erase"}}},
            "inputs":[
                {"id":"facility","type":"reference","target":"facility","required":true,"classification":"internal"},
                {"id":"related","type":"reference","target":"facility","required":true,"classification":"internal"}
            ],
            "plan":{"type":"fixed","effects":[{"id":"link","operation":"patch",
                "target":{"fromInput":"facility"},"set":{"related":{"fromInput":"related"}}}]}
        });
        if action == "clear-party" {
            project["actions"][action]["plan"]["effects"][0]["clear"] = json!(["organization"]);
        }
        for (profile, field) in [
            ("member", "organization"),
            ("observer", "sponsor"),
            ("steward", ""),
        ] {
            let boundary = if field.is_empty() {
                json!("unrestricted")
            } else {
                json!([{"field":field,"membership":"membership"}])
            };
            let targets = json!([{"recordType":"facility","rowBoundaries":boundary}]);
            let grants = &mut project["accessProfiles"][profile]["permissions"];
            grants["actions"]
                .as_array_mut()
                .unwrap()
                .push(json!({"action":action,"operations":["start"],"targets":targets}));
            if profile == "observer" {
                continue;
            }
            let mut grant = json!({"action":action,"targets":targets,
                "readableInputs":["facility","related"],"operations":["get","submit","cancel"]});
            if profile == "member" {
                grant["party"] = json!("owner");
            }
            if !automatic {
                grant["operations"].as_array_mut().unwrap().extend([
                    json!("apply"),
                    json!("edit"),
                    json!("rebase"),
                ]);
            }
            grants["proposals"].as_array_mut().unwrap().push(grant);
        }
    }
    project
}

struct ScopedLink {
    fixture: ActingForFixture,
    member: String,
    steward: String,
    party: String,
    other: String,
    facility: String,
    related: String,
}

impl ScopedLink {
    async fn create() -> Self {
        Self::create_with(scoped_link_project()).await
    }

    async fn create_with(project: Value) -> Self {
        let fixture = ActingForFixture::create_with(project).await;
        let member = fixture.token("linker", "membership:use");
        let steward = fixture.token("steward", "records:manage membership:use");
        let party = fixture.create_org(&steward, "Party", "party").await;
        let other = fixture.create_org(&steward, "Other", "other").await;
        fixture
            .create_membership(
                &steward,
                &party,
                "linker",
                true,
                None,
                None,
                "linker-member",
            )
            .await;
        let create = async |label: &str| {
            let (status, _, body) = fixture
                .send(
                    Method::POST,
                    "/v1/records/facilities?accessProfile=steward",
                    &steward,
                    &[("idempotency-key", label)],
                    Some(json!({"data":{"organization":party,"sponsor":other,"label":label}})),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            body["data"]["recordId"].as_str().unwrap().to_owned()
        };
        let facility = create("facility").await;
        let related = create("related").await;
        Self {
            fixture,
            member,
            steward,
            party,
            other,
            facility,
            related,
        }
    }

    fn input(&self) -> Value {
        json!({"input":{"facility":self.facility,"related":self.related}})
    }

    async fn start(&self, action: &str, for_party: bool) -> (String, String) {
        let mut headers = vec![("idempotency-key", "link-start")];
        if for_party {
            headers.push(("registry-acting-for", &self.party));
        }
        let (status, h, body) = self
            .fixture
            .send(
                Method::POST,
                &format!("/v1/actions/{action}/proposals?accessProfile=member"),
                &self.member,
                &headers,
                Some(self.input()),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        (body["id"].as_str().unwrap().to_owned(), etag_of(&h))
    }

    async fn submit(&self, action: &str, for_party: bool) -> (String, String, Value) {
        let (id, etag) = self.start(action, for_party).await;
        let mut headers = vec![
            ("idempotency-key", "link-submit"),
            ("if-match", etag.as_str()),
        ];
        if for_party {
            headers.push(("registry-acting-for", &self.party));
        }
        let (status, h, body) = self
            .fixture
            .send(
                Method::POST,
                &format!("/v1/proposals/{id}/submit?accessProfile=member"),
                &self.member,
                &headers,
                Some(json!({})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let apply = json!({"submissionVersion":body["submissionVersion"],"effectDigest":body["effectDigest"]});
        (id, etag_of(&h), apply)
    }

    async fn move_to_other(&self, record: &str) {
        let path = format!("/v1/records/facilities/{record}?accessProfile=steward");
        let (status, h, body) = self
            .fixture
            .send(Method::GET, &path, &self.steward, &[], None)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = self
            .fixture
            .send(
                Method::PATCH,
                &path,
                &self.steward,
                &[("idempotency-key", "move"), ("if-match", &etag_of(&h))],
                Some(json!([{"op":"replace","path":"/data/organization","value":self.other}])),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn get(&self, id: &str) -> (String, Value) {
        let (status, h, body) = self
            .fixture
            .send(
                Method::GET,
                &format!("/v1/proposals/{id}?accessProfile=steward"),
                &self.steward,
                &[],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        (etag_of(&h), body)
    }

    async fn post(
        &self,
        id: &str,
        operation: &str,
        etag: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let (status, _, response) = self
            .fixture
            .send(
                Method::POST,
                &format!("/v1/proposals/{id}/{operation}?accessProfile=steward"),
                &self.steward,
                &[("idempotency-key", operation), ("if-match", etag)],
                Some(body),
            )
            .await;
        (status, response)
    }

    /// Activate `project` over the same database, marking Proposals frozen
    /// under a changed Action revision as an activation does, and serve it.
    async fn activate(self, project: &Value, name: &str) -> Self {
        let compiled = ActingForFixture::compile(project);
        let ActingForFixture {
            database,
            mut expected,
            idp,
            ..
        } = self.fixture;
        expected.activation_id = registry_breg::postgres::test_activation_id(name);
        expected.package_digest = format!("sha256:{}", "a".repeat(64));
        let (mut client, task) = database.connect_migration().await;
        let tx = client.transaction().await.unwrap();
        registry_breg::proposal_retention::mark_incompatible_proposals_for_test(
            &tx,
            &compiled,
            &expected.package_digest,
            &expected.activation_id,
        )
        .await
        .unwrap();
        assert_eq!(
            tx.execute(
                "UPDATE registry_internal.registry_state
            SET active_package_digest=$1, active_activation_id=$2::text::uuid WHERE singleton",
                &[&expected.package_digest, &expected.activation_id]
            )
            .await
            .unwrap(),
            1
        );
        tx.commit().await.unwrap();
        task.abort();
        Self {
            fixture: ActingForFixture::serve(database, expected, compiled, idp),
            ..self
        }
    }

    fn assert_outside(&self, (status, body): (StatusCode, Value)) {
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "acting-for.target-outside-party", "{body}");
        for hidden in [&self.facility, &self.related, &self.party, &self.other] {
            assert!(!body.to_string().contains(hidden), "{body}");
        }
        assert!(!body.to_string().contains("organization"), "{body}");
    }

    async fn assert_no_link(&self) {
        let revision = self
            .fixture
            .newest_revision(&self.steward, "facilities", &self.facility, 1)
            .await;
        assert!(revision["domainData"]["related"].is_null(), "{revision}");
        let count: i64 = self
            .fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_revision_commit_members",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        // Two parties, one membership, two facilities, one move.
        assert_eq!(count, 6);
    }
}

#[tokio::test]
async fn party_scope_read_only_input_move_refuses_member_steward_and_replay() {
    let link = ScopedLink::create().await;
    let (id, member_etag, apply) = link.submit("link-manual", true).await;
    link.move_to_other(&link.related).await;
    let (status, _, body) = link
        .fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/apply?accessProfile=member"),
            &link.member,
            &[
                ("idempotency-key", "member-apply"),
                ("if-match", &member_etag),
                ("registry-acting-for", &link.party),
            ],
            Some(apply.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    assert_eq!(body["code"], "precondition.failed");
    let (etag, _) = link.get(&id).await;
    for _ in 0..2 {
        link.assert_outside(link.post(&id, "apply", &etag, apply.clone()).await);
        link.assert_no_link().await;
    }
    let (status, _, body) = link
        .fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/apply?accessProfile=steward"),
            &link.steward,
            &[("idempotency-key", "different-apply"), ("if-match", &etag)],
            Some(apply),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    let (_, blocked) = link.get(&id).await;
    assert_eq!(
        blocked["applicationStatus"]["reason"], "target-outside-party",
        "{blocked}"
    );
    assert_eq!(
        blocked["applicationStatus"]["recovery"], "cancel",
        "{blocked}"
    );
    link.fixture.database.cleanup().await;
}

#[tokio::test]
async fn party_scope_read_only_input_move_blocks_first_automatic_attempt() {
    let link = ScopedLink::create().await;
    let (id, _, _) = link.submit("link-auto", true).await;
    link.move_to_other(&link.related).await;
    assert!(link
        .fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let row = link.fixture.database.admin.query_one(
        "SELECT state, last_error_code, attempt_count::int FROM registry_internal.registry_proposal_application_jobs", &[]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "blocked");
    assert_eq!(row.get::<_, String>(1), "target-outside-party");
    assert_eq!(row.get::<_, i32>(2), 1);
    let (_, blocked) = link.get(&id).await;
    assert_eq!(
        blocked["applicationStatus"]["reason"], "target-outside-party",
        "{blocked}"
    );
    assert_eq!(
        blocked["applicationStatus"]["recovery"], "cancel",
        "{blocked}"
    );
    link.assert_no_link().await;
    link.fixture.database.cleanup().await;
}

#[tokio::test]
async fn party_scope_patch_move_preserves_target_changed_precondition() {
    let link = ScopedLink::create().await;
    let (id, _, apply) = link.submit("link-manual", true).await;
    link.move_to_other(&link.facility).await;
    let (etag, _) = link.get(&id).await;
    let (status, body) = link.post(&id, "apply", &etag, apply).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    assert_eq!(body["code"], "precondition.failed");
    let (_, blocked) = link.get(&id).await;
    assert_eq!(
        blocked["applicationStatus"]["recovery"], "rebase",
        "{blocked}"
    );
    let reason: String = link
        .fixture
        .database
        .admin
        .query_one(
            "SELECT blocked_reason FROM registry_internal.registry_proposal_state",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(reason, "application-rebase");
    link.fixture.database.cleanup().await;
}

#[tokio::test]
async fn party_scope_steward_edit_rebase_and_submit_refuse_moved_input() {
    let link = ScopedLink::create().await;
    let (id, _) = link.start("link-manual", true).await;
    let (etag, _) = link.get(&id).await;
    let mut input = link.input();
    let (status, _, created) = link
        .fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=steward",
            &link.steward,
            &[("idempotency-key", "replacement")],
            Some(json!({"data":{"organization":link.other,"label":"replacement"}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    input["input"]["related"] = created["data"]["recordId"].clone();
    link.assert_outside(link.post(&id, "edit", &etag, input).await);

    link.move_to_other(&link.related).await;
    let (etag, _) = link.get(&id).await;
    link.assert_outside(link.post(&id, "rebase", &etag, link.input()).await);
    link.assert_outside(link.post(&id, "submit", &etag, json!({})).await);
    assert_eq!(link.get(&id).await.0, etag);
    link.fixture.database.cleanup().await;
}

#[tokio::test]
async fn party_scope_uses_only_start_grant_reference_and_only_recorded_attribution() {
    for (action, for_party) in [
        ("link-manual", true),
        ("link-manual", false),
        ("link-auto", false),
    ] {
        let link = ScopedLink::create().await;
        let (id, _, apply) = link.submit(action, for_party).await;
        if action == "link-auto" {
            assert!(link
                .fixture
                .mutations
                .run_automatic_proposal_once_for_test()
                .await
                .unwrap());
        } else {
            let (etag, _) = link.get(&id).await;
            let (status, body) = link.post(&id, "apply", &etag, apply).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let revision = link
            .fixture
            .newest_revision(&link.steward, "facilities", &link.facility, 2)
            .await;
        assert_eq!(revision["domainData"]["related"], link.related);
        let context = link.fixture.stored_change_context(&link.facility).await;
        assert_eq!(
            context.get("actingFor"),
            for_party.then(|| json!(link.party)).as_ref(),
            "{context}"
        );
        link.fixture.database.cleanup().await;
    }
}

#[tokio::test]
async fn party_scope_storage_requires_scope_with_party() {
    let link = ScopedLink::create().await;
    link.start("link-manual", true).await;
    let error = link
        .fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state SET party_scope=NULL",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
    );
    link.fixture.database.cleanup().await;
}

#[tokio::test]
async fn party_scope_survives_activation_removing_start_boundary() {
    let link = ScopedLink::create().await;
    let (id, _, apply) = link.submit("link-manual", true).await;
    link.move_to_other(&link.related).await;

    let mut project = scoped_link_project();
    let grant = project["accessProfiles"]["member"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|grant| grant["action"] == "link-manual")
        .unwrap();
    grant["targets"][0]["rowBoundaries"] = json!("unrestricted");
    let link = link.activate(&project, "link-successor").await;
    // Only an access profile changed, so the Action revision the Proposal is
    // frozen under is still current and Apply reaches the party scope check.
    let (etag, view) = link.get(&id).await;
    assert_ne!(
        view["applicationStatus"]["reason"], "package-changed",
        "{view}"
    );
    link.assert_outside(link.post(&id, "apply", &etag, apply).await);
    link.assert_no_link().await;
    link.fixture.database.cleanup().await;
}

/// The scoped link project with a site Record type that no Action uses yet.
/// The steward may patch sites, so the runtime role may already lock their
/// rows, as it may after a real activation that adds them to an Action.
fn scoped_link_project_with_sites() -> Value {
    let mut project = scoped_link_project();
    project["recordTypes"]["site"] = json!({
        "primaryDataset":project["recordTypes"]["facility"]["primaryDataset"].clone(),
        "route":"sites","mutationMode":"mutable","classification":"internal",
        "fields":[
            {"id":"organization","type":"reference","target":"organization","required":true,"classification":"internal"},
            {"id":"label","type":"string","maximumLength":80,"required":true,"classification":"internal"}
        ]
    });
    project["accessProfiles"]["steward"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType":"site","rowBoundaries":"unrestricted","operations":["create","get","patch"],
            "readableFields":["organization","label"],"writableFields":["organization","label"]
        }));
    project
}

/// A package activated after Start adds a site input to the Action. The
/// scope frozen at Start does not name the site Record type, so the steward
/// cannot rebase the Proposal onto any site, the party's own included; the
/// Proposal still rebases without one.
#[tokio::test]
async fn party_scope_refuses_a_record_type_added_after_start() {
    let link = ScopedLink::create_with(scoped_link_project_with_sites()).await;
    let create_site = async |organization: &str, label: &str| {
        let (status, _, body) = link
            .fixture
            .send(
                Method::POST,
                "/v1/records/sites?accessProfile=steward",
                &link.steward,
                &[("idempotency-key", label)],
                Some(json!({"data":{"organization":organization,"label":label}})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["data"]["recordId"].as_str().unwrap().to_owned()
    };
    let own_site = create_site(&link.party, "site-party").await;
    let other_site = create_site(&link.other, "site-other").await;
    let (id, _) = link.start("link-manual", true).await;

    let mut project = scoped_link_project_with_sites();
    project["actions"]["link-manual"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"site","type":"reference","target":"site","required":false,"classification":"internal"}));
    for profile in ["member", "observer", "steward"] {
        let boundary = if profile == "steward" {
            json!("unrestricted")
        } else {
            json!([{"field":"organization","membership":"membership"}])
        };
        for kind in ["actions", "proposals"] {
            let Some(grants) = project["accessProfiles"][profile]["permissions"]
                .get_mut(kind)
                .and_then(Value::as_array_mut)
            else {
                continue;
            };
            for grant in grants
                .iter_mut()
                .filter(|grant| grant["action"] == "link-manual")
            {
                grant["targets"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"recordType":"site","rowBoundaries":boundary}));
                if let Some(inputs) = grant
                    .get_mut("readableInputs")
                    .and_then(Value::as_array_mut)
                {
                    inputs.push(json!("site"));
                }
            }
        }
    }
    let link = link.activate(&project, "site-successor").await;
    let (etag, view) = link.get(&id).await;
    assert_eq!(view["blockedReason"], "package-changed", "{view}");
    let rebase = async |key: &str, input: Value| {
        let (status, _, body) = link
            .fixture
            .send(
                Method::POST,
                &format!("/v1/proposals/{id}/rebase?accessProfile=steward"),
                &link.steward,
                &[("idempotency-key", key), ("if-match", &etag)],
                Some(input),
            )
            .await;
        (status, body)
    };
    for (key, site) in [("rebase-other", &other_site), ("rebase-own", &own_site)] {
        let mut input = link.input();
        input["input"]["site"] = json!(site);
        let refused = rebase(key, input).await;
        assert!(
            !refused.1.to_string().contains(site.as_str()),
            "{}",
            refused.1
        );
        link.assert_outside(refused);
        assert_eq!(link.get(&id).await.0, etag);
    }
    let (status, body) = rebase("rebase-without-site", link.input()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    link.fixture.database.cleanup().await;
}

#[tokio::test]
async fn party_scope_steward_cannot_add_membership_for_another_party() {
    let mut project = proposed_membership_project();
    project["accessProfiles"]["member"]["requiredScopes"] = json!(["membership:use"]);
    let mut source = project["recordTypes"]["membership"].clone();
    source["route"] = json!("mandates");
    source["indexes"][0]["id"] = json!("mandate-principal-key");
    source["membership"]["profiles"] = json!(["member"]);
    project["recordTypes"]["mandate"] = source;
    let targets = json!([
        {"recordType":"organization","rowBoundaries":[{"field":"id","membership":"mandate"}]},
        {"recordType":"membership","rowBoundaries":[{"field":"organization","membership":"mandate"}]}
    ]);
    let steward = &mut project["accessProfiles"]["steward"]["permissions"];
    let mut grant = steward["records"][1].clone();
    grant["recordType"] = json!("mandate");
    steward["records"].as_array_mut().unwrap().push(grant);
    steward["proposals"][1]["operations"] = json!(["get", "edit", "submit", "apply"]);
    let member = &mut project["accessProfiles"]["member"]["permissions"];
    member["actions"].as_array_mut().unwrap().push(json!({
        "action":"propose-membership","operations":["start"],"targets":targets
    }));
    member["proposals"].as_array_mut().unwrap().push(json!({
        "action":"propose-membership","party":"owner","operations":["get","submit"],
        "readableInputs":["organization","principal","valid-from","valid-until"],"targets":targets
    }));
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("linker", "membership:use");
    let p = fixture.create_org(&steward, "Party", "p").await;
    let q = fixture.create_org(&steward, "Other", "q").await;
    let (status, _, body) = fixture
        .send(
            Method::POST,
            "/v1/records/mandates?accessProfile=steward",
            &steward,
            &[("idempotency-key", "mandate")],
            Some(json!({"data":{"organization":p,"principal":"linker","active":true}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let input = |org: &str| {
        json!({"input":{"organization":org,"principal":"person",
        "validFrom":"2021-01-01T00:00:00Z","validUntil":"2099-01-01T00:00:00Z"}})
    };
    let (status, _, body) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-membership/proposals?accessProfile=member",
            &member,
            &[("idempotency-key", "start"), ("registry-acting-for", &p)],
            Some(input(&p)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["id"].as_str().unwrap();
    let (status, h, body) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?accessProfile=steward"),
            &steward,
            &[],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/edit?accessProfile=steward"),
            &steward,
            &[("idempotency-key", "edit"), ("if-match", &etag_of(&h))],
            Some(input(&q)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "acting-for.target-outside-party");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn party_scope_key_record_patch_requires_its_own_id() {
    let mut project = mixed_target_project();
    // A writable target uses a stored boundary. Both rows name P there,
    // so only the key type's own id distinguishes them.
    project["recordTypes"]["organization"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"sponsor","type":"reference","target":"organization","classification":"internal"
        }));
    let org = &mut project["accessProfiles"]["steward"]["permissions"]["records"][0];
    org["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("patch"));
    org["writableFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("sponsor"));
    org["readableFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("sponsor"));
    let mut action = project["actions"]["propose-touch"].clone();
    action["inputs"].as_array_mut().unwrap().remove(0);
    action["plan"]["effects"].as_array_mut().unwrap().remove(0);
    project["actions"]["rename-party"] = action.clone();
    action["execution"] = json!({"mode":"immediate"});
    project["actions"]["rename-now"] = action;
    let targets = json!([{"recordType":"organization","rowBoundaries":[{"field":"sponsor","membership":"membership"}]}]);
    let grants = &mut project["accessProfiles"]["member"]["permissions"];
    grants["actions"].as_array_mut().unwrap().extend([
        json!({"action":"rename-party","operations":["start"],"targets":targets}),
        json!({"action":"rename-now","operations":["invoke"],"targets":targets,"results":["touch-organization"]}),
    ]);
    grants["proposals"].as_array_mut().unwrap().push(json!({
        "action":"rename-party","party":"owner","operations":["get","edit","submit","apply"],
        "readableInputs":["organization","label"],"targets":targets
    }));
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("linker", "membership:use");
    let p = fixture.create_org(&steward, "Party", "p").await;
    let q = fixture.create_org(&steward, "Other", "q").await;
    fixture
        .create_membership(&steward, &p, "linker", true, None, None, "linker")
        .await;
    for (org, key) in [(&p, "sponsor-p"), (&q, "sponsor-q")] {
        let path = format!("/v1/records/organizations/{org}?accessProfile=steward");
        let (s, h, b) = fixture.send(Method::GET, &path, &steward, &[], None).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        let (s, _, b) = fixture
            .send(
                Method::PATCH,
                &path,
                &steward,
                &[("idempotency-key", key), ("if-match", &etag_of(&h))],
                Some(json!([{"op":"add","path":"/data/sponsor","value":p}])),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    let input = |org: &str| json!({"input":{"organization":org,"label":"renamed"}});
    let (s, h, b) = fixture
        .send(
            Method::POST,
            "/v1/actions/rename-party/proposals?accessProfile=member",
            &member,
            &[("idempotency-key", "start"), ("registry-acting-for", &p)],
            Some(input(&p)),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let id = b["id"].as_str().unwrap();
    let post = async |op: &str, etag: String, body: Value| {
        fixture
            .send(
                Method::POST,
                &format!("/v1/proposals/{id}/{op}?accessProfile=member"),
                &member,
                &[
                    ("idempotency-key", op),
                    ("if-match", &etag),
                    ("registry-acting-for", &p),
                ],
                Some(body),
            )
            .await
    };
    let (s, _, b) = post("edit", etag_of(&h), input(&q)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["code"], "acting-for.target-outside-party");
    let (s, h, b) = post("submit", etag_of(&h), json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _, b) = post(
        "apply",
        etag_of(&h),
        json!({"submissionVersion":b["submissionVersion"],"effectDigest":b["effectDigest"]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _, conditions) = fixture
        .send(
            Method::POST,
            "/v1/actions/rename-now/target-conditions?accessProfile=member",
            &member,
            &[("registry-acting-for", &p)],
            Some(json!({"input":{"organization":q}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{conditions}");
    let mut rename = input(&q);
    rename["preconditions"] = conditions["preconditions"].clone();
    let (s, _, b) = fixture
        .send(
            Method::POST,
            "/v1/actions/rename-now?accessProfile=member",
            &member,
            &[("idempotency-key", "rename"), ("registry-acting-for", &p)],
            Some(rename),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["code"], "acting-for.target-outside-party");
    fixture
        .newest_revision(&steward, "organizations", &q, 2)
        .await;
    fixture.database.cleanup().await;
}

/// A move from the party to another party names the other party's Record as
/// an input, and that Record is outside the frozen scope. The steward's
/// change is refused at the first save, before any value is proposed, so
/// the facility keeps its party.
#[tokio::test]
async fn party_scope_steward_cannot_move_a_record_to_another_party() {
    let mut project = scoped_link_project();
    project["actions"]["move-party"] = json!({
        "execution":{"mode":"proposal","proposal":{"review":{"type":"none"},
            "application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}},
        "inputs":[
            {"id":"facility","type":"reference","target":"facility","required":true,"classification":"internal"},
            {"id":"party","type":"reference","target":"organization","required":true,"classification":"internal"}
        ],
        "plan":{"type":"fixed","effects":[{"id":"move","operation":"patch",
            "target":{"fromInput":"facility"},"set":{"organization":{"fromInput":"party"}}}]}
    });
    let member_targets = json!([
        {"recordType":"facility","rowBoundaries":[{"field":"organization","membership":"membership"}]},
        {"recordType":"organization","rowBoundaries":[{"field":"id","membership":"membership"}]}
    ]);
    let member = &mut project["accessProfiles"]["member"]["permissions"];
    member["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({"action":"move-party","operations":["start"],"targets":member_targets}));
    member["proposals"].as_array_mut().unwrap().push(json!({
        "action":"move-party","party":"owner","operations":["get","submit","cancel"],
        "readableInputs":["facility","party"],"targets":member_targets
    }));
    project["accessProfiles"]["steward"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "action":"move-party","operations":["get","edit","submit","apply","cancel"],
            "readableInputs":["facility","party"],
            "targets":[
                {"recordType":"facility","rowBoundaries":"unrestricted"},
                {"recordType":"organization","rowBoundaries":"unrestricted"}
            ]
        }));
    let link = ScopedLink::create_with(project).await;
    let (status, _, body) = link
        .fixture
        .send(
            Method::POST,
            "/v1/actions/move-party/proposals?accessProfile=member",
            &link.member,
            &[
                ("idempotency-key", "move-start"),
                ("registry-acting-for", &link.party),
            ],
            Some(json!({"input":{"facility":link.facility,"party":link.party}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["id"].as_str().unwrap().to_owned();
    let (etag, _) = link.get(&id).await;
    let moved = json!({"input":{"facility":link.facility,"party":link.other}});
    link.assert_outside(link.post(&id, "edit", &etag, moved).await);
    assert_eq!(link.get(&id).await.0, etag);
    let revision = link
        .fixture
        .newest_revision(&link.steward, "facilities", &link.facility, 1)
        .await;
    assert_eq!(revision["domainData"]["organization"], link.party);
    link.fixture.database.cleanup().await;
}

#[tokio::test]
async fn party_scope_steward_submit_cannot_clear_the_party() {
    let link = ScopedLink::create().await;
    let (id, _) = link.start("clear-party", true).await;
    let (etag, _) = link.get(&id).await;
    let (status, body) = link.post(&id, "submit", &etag, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "acting-for.transfer-refused");
    assert!(!body.to_string().contains(&link.party));
    assert!(!body.to_string().contains("organization"));
    assert_eq!(link.get(&id).await.0, etag);
    link.fixture.database.cleanup().await;
}
