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
use registry_breg::contract::Operation;
use registry_breg::cursor::CursorCodec;
use registry_breg::mutation::MutationFaultPoint;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresRevisionReadService,
    PostgresSnapshotReadService, RegistryLockKey, RegistryStateTestIdentity,
};
use registry_breg::{parse_project_json, CompileProfile};
use registry_platform_audit::{
    derive_acting_for_reference, derive_principal_pseudonym, AuditProfile,
};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::call_context::{
    ActingForContext, CallContextCall, CallContextPerson, CallContextSigner,
    CallContextSigningInput, CallContextVerifier, TXN_TOKEN_HEADER,
};
use registry_platform_oidc::{ActorKind, DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{
    access_token_test_key, assert_json_absent_strings, oidc_verifier_config, MockIdp,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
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
    fn audit_profile() -> AuditProfile {
        AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![0x5a; 32]))
            .expect("audit profile builds")
    }

    async fn create() -> Self {
        Self::create_with(acting_for_project()).await
    }

    async fn create_with(project: Value) -> Self {
        Self::create_with_verifier(project, None).await
    }

    async fn create_with_verifier(project: Value, verifier: Option<CallContextVerifier>) -> Self {
        Self::create_compiled(Self::compile(&project), verifier).await
    }

    async fn create_compiled(
        compiled: Arc<registry_breg::CompiledRegistry>,
        verifier: Option<CallContextVerifier>,
    ) -> Self {
        let (database, expected) = Self::install(&compiled).await;
        let idp = MockIdp::start().await;
        Self::serve(database, expected, compiled, idp, verifier, None)
    }

    async fn install(
        compiled: &registry_breg::CompiledRegistry,
    ) -> (
        TestDatabase,
        registry_breg::postgres::ExpectedRegistryIdentity,
    ) {
        let database = TestDatabase::create(4).await;
        database
            .admin
            .batch_execute("CREATE EXTENSION btree_gist")
            .await
            .expect("admin installs btree_gist");
        database.provision_policy_roles(compiled).await;
        let (mut migration, task) = database.connect_migration().await;
        let tx = migration.transaction().await.unwrap();
        install_compiled_schema(&tx, compiled, &database.runtime_role)
            .await
            .expect("schema installs");
        let expected = initialize_compiled_registry_state_for_test(
            &tx,
            &database.runtime_role,
            compiled,
            RegistryStateTestIdentity {
                package_id: "acting-for-fixture",
                database_id: "db-acting-for",
                label: "acting-for-1",
            },
        )
        .await
        .expect("registry state initializes");
        tx.commit().await.expect("fixture installation commits");
        task.abort();
        (database, expected)
    }

    /// Activate `project` over the same database, marking Proposals frozen
    /// under a changed Action revision as an activation does, and serve it.
    async fn activate(self, project: &Value, name: &str) -> Self {
        let compiled = Self::compile(project);
        let Self {
            database,
            mut expected,
            idp,
            ..
        } = self;
        expected.activation_id = registry_breg::postgres::test_activation_id(name);
        expected.package_digest = format!("sha256:{}", "a".repeat(64));
        database.provision_policy_roles(&compiled).await;
        let (mut client, task) = database.connect_migration().await;
        let tx = client.transaction().await.unwrap();
        registry_breg::postgres::reconcile_compiled_runtime_acl_for_test(
            &tx,
            &compiled,
            &database.runtime_role,
        )
        .await
        .unwrap();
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
        Self::serve(database, expected, compiled, idp, None, None)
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
        verifier: Option<CallContextVerifier>,
        fault: Option<MutationFaultPoint>,
    ) -> Self {
        let issuer = Self::issuer("primary", &idp, AUDIENCE);
        Self::serve_with_issuers(
            database,
            expected,
            compiled,
            idp,
            vec![issuer],
            verifier,
            fault,
        )
    }

    fn issuer(id: &str, idp: &MockIdp, audience: &str) -> AuthenticatorIssuer {
        let mut verifier_config = oidc_verifier_config(idp.issuer(), vec![audience.into()]);
        verifier_config.allowed_clients = vec![
            "test-client".to_owned(),
            "test-agent-client".to_owned(),
            "test-service-client".to_owned(),
        ];
        AuthenticatorIssuer::new(
            id,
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
        ])))
    }

    fn serve_with_issuers(
        database: TestDatabase,
        expected: registry_breg::postgres::ExpectedRegistryIdentity,
        compiled: Arc<registry_breg::CompiledRegistry>,
        idp: MockIdp,
        issuers: Vec<AuthenticatorIssuer>,
        verifier: Option<CallContextVerifier>,
        fault: Option<MutationFaultPoint>,
    ) -> Self {
        let purpose = registry_breg::authority::authority_inventory(&compiled)
            .expect("fixture authority inventory")
            .purpose_required
            .then(|| "purpose".to_owned());
        let authenticator = Arc::new(
            RegistryAuthenticator::with_issuers(
                &compiled,
                issuers,
                AuthorityClaimConfig::new("sub", purpose).with_trusted_actors(
                    std::collections::BTreeMap::from([(
                        "test-agent-client".to_owned(),
                        TRUSTED_AGENT_ACTOR.to_owned(),
                    )]),
                ),
            )
            .expect("authenticator builds")
            .with_call_context_verifier(verifier),
        );

        let pool = database
            .runtime_config
            .build_pool()
            .expect("runtime pool builds");
        let (audit, audit_capture) = capturing(Self::audit_profile());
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
        let mutations = PostgresRecordMutationService::new(
            pool,
            Arc::clone(&compiled),
            expected.clone(),
            "acting-for-fixture",
            lock_key,
            Duration::from_secs(5),
            audit,
        );
        let mutations = Arc::new(match fault {
            Some(point) => mutations.with_fault_for_test(point),
            None => mutations,
        });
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

struct PartyCreate {
    fixture: ActingForFixture,
    member: String,
    party: String,
    record_id: String,
    etag: String,
    /// The Record id of the membership the Create relied on.
    membership: String,
}

impl PartyCreate {
    const MEMBER: &str = "member-create";

    async fn start(verifier: Option<CallContextVerifier>) -> Self {
        let fixture = ActingForFixture::create_with_verifier(acting_for_project(), verifier).await;
        let steward = fixture.token("steward", "records:manage membership:use");
        let member = fixture.token(Self::MEMBER, "membership:use");
        let party = fixture.create_org(&steward, "Org", "org").await;
        let (membership, _) = fixture
            .create_membership(&steward, &party, Self::MEMBER, true, None, None, "mem")
            .await;
        let (status, headers, body) = Self::post(&fixture, &member, &party, None).await;
        assert_eq!(status, StatusCode::CREATED);
        Self {
            fixture,
            member,
            party,
            record_id: body["data"]["recordId"].as_str().unwrap().to_owned(),
            etag: etag_of(&headers),
            membership,
        }
    }

    fn data(party: &str) -> Value {
        json!({"organization": party, "label": "Clinic"})
    }

    async fn post(
        fixture: &ActingForFixture,
        member: &str,
        party: &str,
        context: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut headers = vec![
            ("registry-acting-for", party),
            ("idempotency-key", "party-create"),
        ];
        if let Some(token) = context {
            headers.push((TXN_TOKEN_HEADER, token));
        }
        fixture
            .send(
                Method::POST,
                "/v1/records/facilities?accessProfile=member",
                member,
                &headers,
                Some(json!({"data": Self::data(party)})),
            )
            .await
    }

    async fn assert_refused(self, context: Option<&str>) {
        let (status, headers, problem) =
            Self::post(&self.fixture, &self.member, &self.party, context).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(problem["code"] == "idempotency.key-reused");
        assert!(!headers.contains_key("etag"));
        assert!(!headers.contains_key("location"));
        let private = [
            self.record_id.as_str(),
            &self.etag,
            &self.party,
            &self.member,
            Self::MEMBER,
            "Clinic",
            "party-create",
        ];
        assert!(assert_json_absent_strings(&problem, private.into_iter().chain(context)).is_ok());
        let committed = self.fixture.committed("records.facility.create");
        assert_eq!(committed.len(), 1);
        assert!(committed[0]["basis"] == "own-token");
        let entries = self.fixture.audit_capture.entries();
        let refused = &entries.last().expect("Create refusal")["record"];
        let basis = if context.is_some() {
            "person-context"
        } else {
            "own-token"
        };
        assert!(refused["basis"] == basis);

        let (status, _, list) = self
            .fixture
            .send(
                Method::GET,
                "/v1/records/facilities?accessProfile=member",
                &self.member,
                &[("registry-acting-for", &self.party)],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let items = list["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0]["recordId"] == self.record_id);
        self.fixture.database.cleanup().await;
    }
}

#[tokio::test]
async fn replay_with_another_basis_is_key_reused_and_never_the_stored_answer() {
    let (signer, verifier) = party_call_keys();
    let create = PartyCreate::start(Some(verifier)).await;
    let input = party_call(
        "create-facility",
        &create.fixture.idp.issuer(),
        PartyCreate::MEMBER,
        &create.party,
    );
    let signed = signer.sign(&input, &create.member, 60).await.unwrap();
    create.assert_refused(Some(signed.as_str())).await;
}

/// An activation that changes no rule leaves an exact retry exact, and the
/// caller's membership is still read as it stands now.
#[tokio::test]
async fn a_replay_after_an_activation_needs_the_membership_the_caller_holds_now() {
    let mut create = PartyCreate::start(None).await;
    let steward = create
        .fixture
        .token("steward", "records:manage membership:use");
    create.fixture = create
        .fixture
        .activate(&acting_for_project(), "acting-for-2")
        .await;
    let (status, _, replay) =
        PartyCreate::post(&create.fixture, &create.member, &create.party, None).await;
    assert_eq!(status, StatusCode::CREATED, "{replay}");
    assert_eq!(replay["data"]["recordId"], json!(create.record_id));

    // An ETag names the package it was served under, so read the current one.
    let membership = format!(
        "/v1/records/memberships/{}?accessProfile=steward",
        create.membership
    );
    let (status, headers, current) = create
        .fixture
        .send(Method::GET, &membership, &steward, &[], None)
        .await;
    assert_eq!(status, StatusCode::OK, "{current}");
    let (status, _, ended) = create
        .fixture
        .send(
            Method::PATCH,
            &membership,
            &steward,
            &[
                ("idempotency-key", "end-membership"),
                ("if-match", &etag_of(&headers)),
            ],
            Some(json!([{"op": "replace", "path": "/data/active", "value": false}])),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    create.fixture = create
        .fixture
        .activate(&acting_for_project(), "acting-for-3")
        .await;
    let (status, headers, problem) =
        PartyCreate::post(&create.fixture, &create.member, &create.party, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "acting-for.not-held");
    assert!(!headers.contains_key("location"));
    assert!(
        !problem.to_string().contains(&create.record_id),
        "{problem}"
    );
    create.fixture.database.cleanup().await;
}

fn binding_reference(prefix: &[&str], value: &Value) -> String {
    use sha2::{Digest, Sha256};

    let canonical = registry_platform_canonical_json::canonicalize_json(value).unwrap();
    let mut digest = Sha256::new();
    let parts = prefix.iter().map(|s| s.as_bytes());
    for part in parts.chain([canonical.as_slice()]) {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part);
    }
    format!("sha256:{}", hex::encode(digest.finalize()))
}

#[tokio::test]
async fn a_party_receipt_without_a_basis_answers_key_reused_and_does_not_run_again() {
    use registry_platform_canonical_json::canonicalize_json;
    use sha2::{Digest, Sha256};

    let create = PartyCreate::start(None).await;
    let request = json!({
        "method": "POST", "route": "/v1/records/facilities", "targetRecord": null,
        "expectedEtag": null, "mutationBody": {"create": PartyCreate::data(&create.party)},
        "responseRepresentation": "application/json",
    });
    let mut binding = json!({
        "context": {
            "entityId": "facility", "principal": PartyCreate::MEMBER,
            "selectedAccessProfile": "member", "verifiedPurpose": null, "rowBoundaries": [],
            "actingFor": create.party,
        },
        "method": request["method"], "route": request["route"], "targetRecord": null,
        "contractReference": registry_breg::mutation::MutationPlan::from_compiled(
            &ActingForFixture::compile(&acting_for_project()),
            "records.facility.create",
        )
        .unwrap()
        .contract_reference("member"),
        "responseFields": ["label", "number", "organization", "related"],
        "canonicalRequestDigest": hex::encode(Sha256::digest(canonicalize_json(&request).unwrap())),
    });
    let reference = |value: &Value| binding_reference(&["breg-idempotency-binding-v3"], value);
    // Match the live receipt first so the only difference is the missing basis.
    let legacy = reference(&binding);
    binding["context"]["basis"] = json!("own-token");
    let changed = create
        .fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_idempotency SET binding_reference = $1
             WHERE binding_reference = $2 AND result_kind = 'record'",
            &[&legacy, &reference(&binding)],
        )
        .await
        .unwrap();
    assert_eq!(changed, 1, "expected the exact current Create receipt");
    create.assert_refused(None).await;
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

fn assert_parties_page(
    headers: &axum::http::HeaderMap,
    page: &Value,
    register: &str,
    parties: &[Value],
    next_cursor: Option<&str>,
) {
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(
        page,
        &json!({
            "register": register,
            "parties": parties,
            "pageInfo": {"hasMore": next_cursor.is_some(), "nextCursor": next_cursor}
        })
    );
}

#[tokio::test]
async fn parties_list_names_the_register_the_bearer_was_accepted_for() {
    const PARTNER_AUDIENCE: &str = "urn:breg:acting-for-partner";
    let compiled = ActingForFixture::compile(&acting_for_project());
    let (database, expected) = ActingForFixture::install(&compiled).await;
    let primary = MockIdp::start().await;
    let partner = MockIdp::start().await;
    // Each principal-reading profile belongs to just one issuer.
    let issuers = vec![
        ActingForFixture::issuer("primary", &primary, AUDIENCE)
            .with_access_profiles(["member".to_owned()]),
        ActingForFixture::issuer("partner", &partner, PARTNER_AUDIENCE)
            .with_access_profiles(["observer".to_owned()]),
    ];
    // The register is available even without a call context verifier.
    let fixture = ActingForFixture::serve_with_issuers(
        database, expected, compiled, primary, issuers, None, None,
    );
    for (idp, register) in [(&fixture.idp, AUDIENCE), (&partner, PARTNER_AUDIENCE)] {
        // Identical audience lists make the accepting rule the only way to choose.
        let token = idp.mint_token(json!({
            "aud": [AUDIENCE, PARTNER_AUDIENCE],
            "sub": "member-nobody",
            "azp": "test-client",
            "client_id": "test-client",
            "scope": "membership:use"
        }));
        let (status, headers, page) = fixture
            .send(Method::GET, "/v1/acting-for/parties", &token, &[], None)
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_parties_page(&headers, &page, register, &[], None);
    }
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

    // 1. Lists ONLY active in-window parties, no display labels, and no
    //    validity: none of the caller's profiles reads the membership fields.
    let (s, headers, all) = fixture
        .send(Method::GET, "/v1/acting-for/parties", &member, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{all}");
    let parties = all["parties"].as_array().unwrap();
    assert_parties_page(&headers, &all, AUDIENCE, parties, None);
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
    let (s, headers, p1) = fixture
        .send(
            Method::GET,
            "/v1/acting-for/parties?limit=1",
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{p1}");
    let cursor = p1["pageInfo"]["nextCursor"].as_str().unwrap();
    assert_parties_page(&headers, &p1, AUDIENCE, &parties[..1], Some(cursor));

    let (s, headers, p2) = fixture
        .send(
            Method::GET,
            &format!("/v1/acting-for/parties?limit=1&cursor={cursor}"),
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{p2}");
    assert_parties_page(&headers, &p2, AUDIENCE, &parties[1..], None);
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
    let (s, headers, empty) = fixture
        .send(
            Method::GET,
            "/v1/acting-for/parties",
            &other_member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{empty}");
    assert_parties_page(&headers, &empty, AUDIENCE, &[], None);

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

/// The party list applies the caller's field grants on the membership source
/// and names only sources and profiles that a grant of the caller uses.
#[tokio::test]
async fn real_postgres_acting_for_parties_apply_field_grants_and_list_only_used_sources() {
    let mut project = acting_for_project();
    // `member-no-prov` may read its own membership rows, including valid-from
    // but not valid-until.
    project["accessProfiles"]["member-no-prov"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "membership",
            "operations": ["get"],
            "rowBoundaries": [{"field": "principal", "claim": "sub", "operator": "equals"}],
            "readableFields": ["organization", "valid-from"]
        }));
    // `unused-membership` lists `member`, but no grant is bounded by it.
    let mut unused = project["recordTypes"]["scoped-membership"].clone();
    unused["route"] = json!("unused-memberships");
    unused.as_object_mut().unwrap().remove("accessRequirements");
    unused["membership"]["profiles"] = json!(["member"]);
    project["recordTypes"]["unused-membership"] = unused;
    let mut unused_grant =
        project["accessProfiles"]["scoped-admin"]["permissions"]["records"][2].clone();
    unused_grant["recordType"] = json!("unused-membership");
    project["accessProfiles"]["scoped-admin"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .push(unused_grant);
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let scoped_admin = fixture.token("steward", "records:manage scoped:extra");
    let plain = fixture.token("p-fg", "membership:use");
    let granted = fixture.token("p-fg", "membership:use membership:no-prov");

    let org = fixture.create_org(&steward, "Windowed", "p-fg-org").await;
    let org_unused = fixture.create_org(&steward, "Unused", "p-fg-unused").await;
    fixture
        .create_membership(
            &steward,
            &org,
            "p-fg",
            true,
            Some("2020-01-01T00:00:00Z"),
            Some("2099-01-01T00:00:00Z"),
            "p-fg-m",
        )
        .await;
    let (s, _, body) = fixture
        .send(
            Method::POST,
            "/v1/records/unused-memberships?accessProfile=scoped-admin",
            &scoped_admin,
            &[("idempotency-key", "p-fg-unused-m")],
            Some(
                json!({"data": {"organization": org_unused, "principal": "p-fg", "active": true}}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");

    let listed = |sources: Value| {
        json!({
            "register": AUDIENCE,
            "parties": [{"party": &org, "recordType": "organization", "sources": sources}],
            "pageInfo": {"hasMore": false, "nextCursor": null},
        })
    };
    // Without the field grant the window is withheld, and the unused
    // source's party is not listed.
    let (s, _, page) = fixture
        .send(Method::GET, "/v1/acting-for/parties", &plain, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(
        page,
        listed(json!([{
            "recordType": "membership",
            "profiles": ["limited", "member", "observer"],
        }])),
    );
    // A profile that reads valid-from discloses it, and only it.
    let (s, _, page) = fixture
        .send(Method::GET, "/v1/acting-for/parties", &granted, &[], None)
        .await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(
        page,
        listed(json!([{
            "recordType": "membership",
            "profiles": ["limited", "member", "member-no-prov", "observer"],
            "validFrom": "2020-01-01T00:00:00Z",
        }])),
    );
    fixture.database.cleanup().await;
}

/// A write route that refuses `Registry-Acting-For` as not applicable does so
/// before it writes: no Record row, revision, commit, outbox entry or
/// idempotency receipt, and no committed audit record. The same key then
/// serves the request without the header.
#[tokio::test]
async fn real_postgres_acting_for_refused_writes_leave_no_side_effect() {
    let project = acting_for_project();
    let compiled = ActingForFixture::compile(&project);
    let tables = ["organization", "membership", "facility"]
        .map(|id| compiled.entities()[id].physical_table.clone());
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let org = fixture.create_org(&steward, "NSE Org", "nse-org").await;
    let (membership, membership_etag) = fixture
        .create_membership(&steward, &org, "member-nse", true, None, None, "nse-m")
        .await;
    let (s, headers, facility) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=steward",
            &steward,
            &[("idempotency-key", "nse-f")],
            Some(json!({"data": {"organization": org, "label": "NSE Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{facility}");
    let facility = facility["data"]["recordId"].as_str().unwrap().to_owned();
    let facility_etag = etag_of(&headers);

    let state = async || {
        let [organizations, memberships, facilities] = &tables;
        fixture
            .database
            .admin
            .query_one(
                &format!(
                    "SELECT jsonb_build_array(
                       (SELECT jsonb_agg(o ORDER BY o.record_id) FROM registry_data.\"{organizations}\" o),
                       (SELECT jsonb_agg(m ORDER BY m.record_id) FROM registry_data.\"{memberships}\" m),
                       (SELECT jsonb_agg(f ORDER BY f.record_id) FROM registry_data.\"{facilities}\" f),
                       (SELECT count(*) FROM registry_internal.registry_revisions),
                       (SELECT count(*) FROM registry_internal.registry_revision_commits),
                       (SELECT count(*) FROM registry_internal.registry_revision_commit_members),
                       (SELECT count(*) FROM registry_internal.registry_outbox),
                       (SELECT count(*) FROM registry_internal.registry_idempotency))"
                ),
                &[],
            )
            .await
            .unwrap()
            .get::<_, Value>(0)
    };
    let create = || {
        (
            Method::POST,
            "/v1/records/facilities?accessProfile=steward".to_owned(),
            vec![("idempotency-key", "nse-create".to_owned())],
            json!({"data": {"organization": org, "label": "NSE Annex"}}),
        )
    };
    // The steward's grants carry no membership boundary, so every route
    // refuses the header whichever party it names.
    let writes = [
        create(),
        (
            Method::PATCH,
            format!("/v1/records/facilities/{facility}?accessProfile=steward"),
            vec![
                ("idempotency-key", "nse-patch".to_owned()),
                ("if-match", facility_etag.clone()),
            ],
            json!([{"op": "replace", "path": "/data/label", "value": "NSE Moved"}]),
        ),
        (
            Method::DELETE,
            format!("/v1/records/memberships/{membership}?accessProfile=steward"),
            vec![
                ("idempotency-key", "nse-tombstone".to_owned()),
                ("if-match", membership_etag.clone()),
            ],
            Value::Null,
        ),
        (
            Method::POST,
            "/v1/records/facilities:batch?accessProfile=steward".to_owned(),
            vec![("idempotency-key", "nse-batch".to_owned())],
            json!({"items": [{"operation": "create",
                              "data": {"organization": org, "label": "NSE Batch"}}]}),
        ),
    ];
    let before = state().await;
    for (method, path, headers, body) in writes {
        let audit_before = fixture.audit_capture.entries().len();
        let mut headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        headers.push(("registry-acting-for", &org));
        let body = (!body.is_null()).then_some(body);
        let (s, _, refused) = fixture
            .send(method.clone(), &path, &steward, &headers, body)
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{method} {path}: {refused}");
        assert_eq!(
            refused["code"], "request.acting-for-not-applicable",
            "{method} {path}"
        );
        assert_eq!(state().await, before, "{method} {path} left a side effect");
        let committed = fixture.audit_capture.entries()[audit_before..]
            .iter()
            .filter(|entry| entry["record"]["outcome"] == "committed")
            .count();
        assert_eq!(committed, 0, "{method} {path} audited a commit");
    }
    // No receipt holds the key, so it serves the headerless request.
    let (method, path, headers, body) = create();
    let (s, _, created) = fixture
        .send(
            method,
            &path,
            &steward,
            &[(headers[0].0, &headers[0].1)],
            Some(body),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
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
    database.provision_policy_roles(&compiled).await;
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
        let member_role = registry_breg::postgres::policy_role_name(
            &database.runtime_role,
            registry_breg::generated_ddl::PolicyRoleKind::Record,
            "member",
        );
        tx.execute(
            "SELECT set_config('registry.principal', 'member-iso', true),
                    set_config('registry.access_profile', 'member', true),
                    set_config('registry.purpose', '', true),
                    set_config('registry.row_boundaries', '[]', true),
                    set_config('registry.active_package_revision', $1, true),
                    set_config('registry.recipients', '', true),
                    set_config('registry.acting_for', $2, true),
                    pg_catalog.set_config('role', $3, true)",
            &[
                &expected.activation_id,
                &org_a.to_string(),
                &member_role.as_str(),
            ],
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
        let member_role = registry_breg::postgres::policy_role_name(
            &database.runtime_role,
            registry_breg::generated_ddl::PolicyRoleKind::Record,
            "member",
        );
        tx.execute(
            "SELECT set_config('registry.principal', 'member-iso', true),
                    set_config('registry.access_profile', 'member', true),
                    set_config('registry.purpose', '', true),
                    set_config('registry.row_boundaries', '[]', true),
                    set_config('registry.active_package_revision', $1, true),
                    set_config('registry.recipients', '', true),
                    pg_catalog.set_config('role', $2, true)",
            &[&expected.activation_id, &member_role.as_str()],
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

    // An Action that opens a Proposal is answered beside the Record. It checks
    // the party under its Proposal role.
    for (party, status) in [(&org1, StatusCode::OK), (&org3, StatusCode::FORBIDDEN)] {
        let (s, _, answer) = fixture
            .send(
                Method::GET,
                &format!("/v1/records/facilities/{fac1_id}?accessProfile=member&include=actions"),
                &member,
                &[("registry-acting-for", party)],
                None,
            )
            .await;
        assert_eq!(s, status, "{answer}");
        if status == StatusCode::OK {
            let proposal = answer
                .pointer("/actions")
                .or_else(|| answer.pointer("/data/actions"))
                .and_then(Value::as_array)
                .and_then(|actions| {
                    actions
                        .iter()
                        .find(|action| action["action"] == "propose-move")
                })
                .unwrap_or_else(|| panic!("{answer}"));
            assert_eq!(proposal["availability"]["available"], true, "{answer}");
        } else {
            assert_eq!(answer["code"], "acting-for.not-held");
        }
    }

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

fn party_call_keys() -> (CallContextSigner, CallContextVerifier) {
    let signer = CallContextSigner::from_private_jwk(
        "https://session.example.test",
        access_token_test_key(jsonwebtoken::Algorithm::ES256),
    )
    .unwrap();
    let jwks = serde_json::to_vec(&json!({"keys": [signer.public_jwk()]})).unwrap();
    let verifier = CallContextVerifier::from_jwks_bytes(signer.trust_domain(), &jwks).unwrap();
    (signer, verifier)
}

fn party_call(id: &str, issuer: &str, member: &str, party: &str) -> CallContextSigningInput {
    CallContextSigningInput {
        call_id: id.to_owned(),
        audience: AUDIENCE.to_owned(),
        call: CallContextCall::DirectPageParty {
            person: CallContextPerson {
                sign_in_issuer: issuer.to_owned(),
                subject: member.to_owned(),
                sign_in: "citizen".to_owned(),
            },
            acting_for: ActingForContext {
                register: AUDIENCE.to_owned(),
                party: party.to_owned(),
            },
        },
    }
}

#[tokio::test]
async fn real_postgres_acting_for_ingestion_runs_bind_party_and_refuse_revoked_and_non_membership()
{
    use sha2::{Digest, Sha256};

    const RUNS: &str = "/v1/records/facilities/ingestion-runs";
    const MEMBER: &str = "member-ing";
    const STEWARD: &str = "ingestion-steward";
    const INGESTION: &str = "breg-ingestion-audit/v1";
    const REGULAR: &str = "breg-audit/v3";
    let (signer, verifier) = party_call_keys();
    let mut project = stated_record_project();
    // The same service also holds a Batch grant without actingFor.
    let mut direct = project["accessProfiles"]["service-member"].clone();
    direct["permissions"]["records"] =
        project["accessProfiles"]["member"]["permissions"]["records"].clone();
    project["accessProfiles"]["service-direct"] = direct;
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!("service-direct"));
    let fixture =
        ActingForFixture::create_with_verifier(project.clone(), Some(verifier.clone())).await;
    let steward = fixture.token(STEWARD, "records:manage membership:use");
    let member = fixture.token(MEMBER, "membership:use");

    let org1 = fixture.create_org(&steward, "Ing Org 1", "ing-o1").await;
    let org2 = fixture.create_org(&steward, "Ing Org 2", "ing-o2").await;
    let (mem1_id, mem1_etag) = fixture
        .create_membership(&steward, &org1, MEMBER, true, None, None, "ing-m1")
        .await;
    let (mem2_id, _) = fixture
        .create_membership(&steward, &org2, MEMBER, true, None, None, "ing-m2")
        .await;

    let hasher = ActingForFixture::audit_profile().key_hasher();
    let issuer = fixture.idp.issuer();
    let principal = hasher
        .audit_reference_hash(
            "breg-ingestion-principal-v1",
            &fixture.expected.database_id,
            MEMBER,
        )
        .unwrap();
    let subject_digest = hex::encode(Sha256::digest(MEMBER));
    let steward_digest = hex::encode(Sha256::digest(STEWARD));
    let exchange = async |fixture: &ActingForFixture,
                          method: Method,
                          uri: &str,
                          party: &str,
                          bearer: &str,
                          body: Option<&Value>,
                          call_id: Option<&str>| {
        let mut headers = vec![("registry-acting-for", party)];
        let mut forbidden = vec![
            MEMBER,
            STEWARD,
            "test-client",
            &issuer,
            &subject_digest,
            &steward_digest,
            &org1,
            &org2,
            &mem1_id,
            &mem2_id,
            &member,
            &steward,
            "Ingested Clinic",
        ];
        let signed;
        if let Some(id) = call_id {
            let input = party_call(id, &issuer, MEMBER, party);
            signed = signer.sign(&input, bearer, 60).await.unwrap();
            headers.push((TXN_TOKEN_HEADER, signed.as_str()));
            forbidden.push(signed.as_str());
        }
        let before = fixture.audit_capture.entries().len();
        let (actual, _, response) = fixture
            .send(method, uri, bearer, &headers, body.cloned())
            .await;
        let entries = fixture.audit_capture.entries().split_off(before);
        let reference = registry_breg::audit::acting_for_reference(
            &hasher,
            &fixture.expected.activation_id,
            party.parse().unwrap(),
        )
        .unwrap();
        let context = call_id.map(|id| json!({
            "callerKind": "person", "via": "page", "callId": id, "signIn": "citizen",
            "principalPseudonym": derive_principal_pseudonym(&hasher, &issuer, MEMBER).unwrap(),
            "actingForRegister": AUDIENCE,
            "actingForReference": derive_acting_for_reference(&hasher, AUDIENCE, party).unwrap(),
        }));
        let basis = if call_id.is_some() {
            "person-context"
        } else {
            "own-token"
        };
        for (index, entry) in entries.iter().enumerate() {
            assert!(
                assert_json_absent_strings(entry, &forbidden).is_ok(),
                "raw value in audit"
            );
            let record = &entry["record"];
            assert!(entry["correlation"].is_string());
            assert_eq!(entry["correlation"], entries[0]["correlation"]);
            assert!(record["actingForReference"] == reference);
            assert_eq!(
                record["basis"], basis,
                "entry {index} for {} ({call_id:?})",
                entries[0]["record"]["transition"]
            );
            if entry["schema"] == INGESTION {
                assert!(record["principalReference"] == principal);
                assert_eq!(record["selectedAccessProfile"], "member");
            }
            if index == 0 && entries.len() > 1 {
                assert_eq!(entry["phase"], "request");
                assert!(record.get("callContext") == context.as_ref());
            } else {
                assert_eq!(entry["phase"], "response");
                assert!(record.get("callContext").is_none());
            }
        }
        (actual, response, entries)
    };
    let assert_refusal = |entries: &[Value]| {
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["schema"], REGULAR);
        assert_eq!(entries[0]["record"]["phase"], "refusal");
        assert!(entries[0]["record"].get("memberships").is_none());
    };
    let assert_run = |entries: &[Value], transition: &str, outcome: &str| {
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["schema"], INGESTION);
        assert_eq!(entries[0]["record"]["transition"], transition);
        assert_eq!(entries[1]["schema"], INGESTION);
        if outcome == "disclosure" {
            assert_eq!(entries[1]["record"]["kind"], "ingestionReceipt");
            assert_eq!(entries[1]["record"]["phase"], "disclosure");
        } else {
            assert_eq!(entries[1]["record"]["kind"], "ingestionRun");
            assert_eq!(entries[1]["record"]["outcome"], outcome);
            if outcome == "refused" {
                assert!(entries[1]["record"].get("memberships").is_none());
            }
        }
    };
    let runs = format!("{RUNS}?accessProfile=member");
    let plan = |party: &str, label: &str| {
        let chunk_items = vec![json!({
            "operation": "create",
            "data": {"organization": party, "label": label}
        })];
        let canonical_bytes =
            registry_platform_canonical_json::canonicalize_json(&json!({"items": chunk_items}))
                .unwrap();
        let chunk_digest = hex::encode(Sha256::digest(&canonical_bytes));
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
        let chunk = json!({
            "chunkIndex": 0,
            "digest": chunk_digest,
            "prefixDigest": chunk_digest,
            "items": chunk_items
        });

        (run_body, chunk)
    };
    let (run_body, chunk) = plan(&org1, "Ingested Clinic A");

    // Non-membership steward profile refuses Registry-Acting-For on ingestion runs with 400.
    let mut steward_run = run_body.clone();
    steward_run["profileId"] = json!("steward");
    let (s, non_mem, entries) = exchange(
        &fixture,
        Method::POST,
        "/v1/records/facilities/ingestion-runs?accessProfile=steward",
        &org1,
        &steward,
        Some(&steward_run),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(non_mem["code"], "request.acting-for-not-applicable");
    assert_refusal(&entries);

    let create = async |party: &str, body: &Value, call_id: Option<&str>| {
        let (s, created, entries) = exchange(
            &fixture,
            Method::POST,
            &runs,
            party,
            &member,
            Some(body),
            call_id,
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        assert_run(&entries, "create", "created");
        created["run"]["runId"].as_str().unwrap().to_owned()
    };
    // Membership-bounded member creates an ingestion run bound to org1.
    let run_id = create(&org1, &run_body, None).await;

    // Even a service stating a current member must be refused before a run
    // lookup. The table lock makes a lookup observable even if it returns no rows.
    let service = fixture.service_token("svc-holder", "membership:service");
    let admin = &fixture.database.admin;
    admin
        .batch_execute(
            "BEGIN; LOCK TABLE registry_internal.registry_ingestion_runs IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();
    let mut unexpected = Vec::new();
    for profile in ["service-member", "service-direct"] {
        let mut body = run_body.clone();
        body["profileId"] = json!(profile);
        for (step, method, suffix, body) in [
            ("create", Method::POST, String::new(), Some(body)),
            ("list", Method::GET, String::new(), None),
            ("read", Method::GET, format!("/{run_id}"), None),
            (
                "submit",
                Method::POST,
                format!("/{run_id}/chunks"),
                Some(chunk.clone()),
            ),
        ] {
            let uri = format!("{RUNS}{suffix}?accessProfile={profile}");
            let headers = [
                ("registry-acting-for", org1.as_str()),
                ("registry-acting-for-actor", MEMBER),
                ("registry-run-id", "clinic-run"),
                ("registry-run-step", step),
                ("registry-run-attempt", "1"),
            ];
            let request = fixture.send(method, &uri, &service, &headers, body);
            let answer = tokio::time::timeout(Duration::from_secs(30), request)
                .await
                .map(|(status, _, problem)| (status, problem["code"].clone()));
            if !matches!(&answer, Ok((StatusCode::BAD_REQUEST, code))
                if code == "request.acting-for-statement-not-accepted")
            {
                unexpected.push((profile, step, answer));
            }
        }
    }
    admin.batch_execute("ROLLBACK").await.unwrap();
    let stored = admin
        .query_one(
            "SELECT run_id::text, next_chunk_index, last_attempt_outcome,
                    (SELECT count(*) FROM registry_internal.registry_ingestion_run_chunks),
                    (SELECT count(*) FROM registry_internal.registry_revision_commit_members)
               FROM registry_internal.registry_ingestion_runs",
            &[],
        )
        .await
        .expect("only the member's run exists");
    assert_eq!(stored.get::<_, String>(0), run_id);
    assert_eq!(stored.get::<_, i64>(1), 0, "checkpoint unchanged");
    assert_eq!(stored.get::<_, Option<String>>(2), None, "no attempt");
    assert_eq!(stored.get::<_, i64>(3), 0, "no chunk receipt");
    assert_eq!(
        stored.get::<_, i64>(4),
        4,
        "only two parties and two memberships"
    );

    let member_call = async |method, path: &str, body: Option<&Value>, call_id: Option<&str>| {
        exchange(&fixture, method, path, &org1, &member, body, call_id).await
    };

    // Listing under org1 shows the run; listing under org2 does NOT.
    for (party, count) in [(&org1, 1), (&org2, 0)] {
        let (s, list, _) = exchange(&fixture, Method::GET, &runs, party, &member, None, None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(list["runs"].as_array().unwrap().len(), count);
    }

    // Reading the run under org2 is refused with profile-mismatch (bound context differs).
    let read = format!("{RUNS}/{run_id}?accessProfile=member");
    let (s, read_wrong, _) =
        exchange(&fixture, Method::GET, &read, &org2, &member, None, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(read_wrong["code"], "ingestion.profile-mismatch");

    // v0.59.0 bound the party without a basis. Match the current reference
    // before replacing just that binding on an otherwise identical open run.
    let legacy_id = create(&org1, &run_body, None).await;
    let mut context = json!({
        "entityId": "facility", "principal": MEMBER, "selectedAccessProfile": "member",
        "verifiedPurpose": null, "rowBoundaries": [], "actingFor": org1,
    });
    let scope = ["breg-ingestion-context-v2", &fixture.expected.database_id];
    let legacy = binding_reference(&scope, &context);
    context["basis"] = json!("own-token");
    let current = binding_reference(&scope, &context);
    let changed = admin
        .execute(
            "UPDATE registry_internal.registry_ingestion_runs SET bound_context_reference = $1
             WHERE run_id::text = $2 AND bound_context_reference = $3",
            &[&legacy, &legacy_id, &current],
        )
        .await
        .unwrap();
    assert_eq!(changed, 1, "expected the exact current party run");

    // The same member still holds org1 and sees only the current run.
    let (s, list, _) = member_call(Method::GET, &runs, None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list["runs"].as_array().unwrap().len(), 1);
    assert_eq!(list["runs"][0]["runId"], run_id);
    for (method, suffix, body) in [
        (Method::GET, "", None),
        (Method::POST, "/chunks", Some(&chunk)),
        (Method::POST, "/cancel", None),
    ] {
        let path = format!("{RUNS}/{legacy_id}{suffix}?accessProfile=member");
        let (s, refused, _) = member_call(method, &path, body, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refused["code"], "ingestion.profile-mismatch", "{path}");
    }
    let stored = admin
        .query_one(
            "SELECT status, next_chunk_index, committed_items, committed_prefix_digest,
                    last_attempt_outcome
               FROM registry_internal.registry_ingestion_runs WHERE run_id::text = $1",
            &[&legacy_id],
        )
        .await
        .unwrap();
    assert_eq!(stored.get::<_, String>(0), "open");
    assert_eq!(stored.get::<_, i64>(1), 0);
    assert_eq!(stored.get::<_, i64>(2), 0);
    assert_eq!(stored.get::<_, String>(3), hex::encode(Sha256::digest([])));
    assert_eq!(stored.get::<_, Option<String>>(4), None);

    // Submitting chunk 0 under org1 succeeds and writes changeContext.actingFor == org1.
    let chunks = format!("{RUNS}/{run_id}/chunks?accessProfile=member");
    let receipt = format!("{RUNS}/{run_id}/chunks/0/receipt?accessProfile=member");
    let submit = async |path: &str, chunk: &Value, call_id: Option<&str>| {
        let (s, response, entries) = member_call(Method::POST, path, Some(chunk), call_id).await;
        assert_eq!(
            s,
            StatusCode::OK,
            "fresh chunk, signed={}",
            call_id.is_some()
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["schema"], REGULAR);
        assert_eq!(entries[1]["schema"], REGULAR);
        assert_eq!(entries[1]["record"]["outcome"], "committed");
        let membership = hasher
            .audit_reference_hash("breg-record-v1", &fixture.expected.activation_id, &mem1_id)
            .unwrap();
        assert!(
            entries[1]["record"]["memberships"]
                == json!([{
                    "recordType": "membership", "recordReference": membership, "recordRevision": 1,
                }])
        );
        assert_eq!(entries[2]["schema"], INGESTION);
        assert_eq!(entries[2]["record"]["outcome"], "committed");
        assert_eq!(response["receipt"]["replayed"], false);
        response
    };
    let chunk_res = submit(&chunks, &chunk, None).await;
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

    // A signed fresh chunk has one context on the batch request alone.
    // A separate run creates another facility, whose label must be unique.
    let (signed_body, signed_chunk) = plan(&org1, "Ingested Clinic B");
    let signed_id = create(&org1, &signed_body, Some("create")).await;
    let signed_chunks = format!("{RUNS}/{signed_id}/chunks?accessProfile=member");
    let signed_receipt = format!("{RUNS}/{signed_id}/chunks/0/receipt?accessProfile=member");

    // The same member and party cannot switch basis for a replay or a fresh chunk.
    // Both fail the run binding before a run attempt opens.
    for (path, body, call_id) in [
        (&chunks, &chunk, Some("cross-replay")),
        (&signed_chunks, &signed_chunk, None),
    ] {
        let (s, refused, entries) = member_call(Method::POST, path, Some(body), call_id).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(refused["code"], "ingestion.profile-mismatch");
        assert_refusal(&entries);
    }
    submit(&signed_chunks, &signed_chunk, Some("submit")).await;

    // Each disclosure carries actingForReference and the run's original basis.
    for (path, body, receipt_path, replay, recover) in [
        (&chunks, &chunk, &receipt, None, None),
        (
            &signed_chunks,
            &signed_chunk,
            &signed_receipt,
            Some("replay"),
            Some("recover"),
        ),
    ] {
        let (s, replayed, entries) = member_call(Method::POST, path, Some(body), replay).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(replayed["receipt"]["replayed"], true);
        assert_run(&entries, "submitChunk", "disclosure");
        let (s, recovered, entries) = member_call(Method::GET, receipt_path, None, recover).await;
        assert_eq!(s, StatusCode::OK);
        assert!(recovered == replayed["receipt"]);
        assert_run(&entries, "chunkReceipt", "disclosure");
    }

    let open_id = create(&org1, &run_body, Some("open")).await;
    let cancel = format!("{RUNS}/{open_id}/cancel?accessProfile=member");
    // Receipt recovery and cancellation open an audited attempt before checking the binding.
    for (method, path, transition, call_id) in [
        (Method::GET, &receipt, "chunkReceipt", Some("cross-recover")),
        (Method::POST, &cancel, "cancel", None),
    ] {
        let (s, refused, entries) = member_call(method, path, None, call_id).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(refused["code"], "ingestion.profile-mismatch");
        assert_run(&entries, transition, "refused");
    }
    let (s, _, entries) = member_call(Method::POST, &cancel, None, Some("cancel")).await;
    assert_eq!(s, StatusCode::OK);
    assert_run(&entries, "cancel", "cancelled");

    let open_id = create(&org1, &run_body, None).await;
    let cancel = format!("{RUNS}/{open_id}/cancel?accessProfile=member");
    let (s, _, entries) = member_call(Method::POST, &cancel, None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_run(&entries, "cancel", "cancelled");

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

    for path in [&runs, &read] {
        let (s, refused, _) = member_call(Method::GET, path, None, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(refused["code"], "acting-for.not-held");
    }
    // A revoked chunk is refused before a run attempt opens.
    for call_id in [None, Some("revoked-chunk")] {
        let (s, refused, entries) = member_call(Method::POST, &chunks, Some(&chunk), call_id).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(refused["code"], "acting-for.not-held");
        assert_refusal(&entries);
    }
    let cancel = format!("{RUNS}/{run_id}/cancel?accessProfile=member");
    for (method, path, body, transition, call_id) in [
        (Method::POST, &runs, Some(&run_body), "create", None),
        (Method::GET, &receipt, None, "chunkReceipt", None),
        (Method::POST, &cancel, None, "cancel", None),
        (Method::GET, &receipt, None, "chunkReceipt", Some("revoked")),
    ] {
        let (s, refused, entries) = member_call(method, path, body, call_id).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(refused["code"], "acting-for.not-held");
        assert_run(&entries, transition, "refused");
    }

    // Membership in org2 is still active. An activation that changes a rule of
    // the Record type blocks its open run, and the earlier open run of org1.
    let (mut run_body, chunk) = plan(&org2, "Ingested Clinic C");
    let open_id = create(&org2, &run_body, None).await;
    let mut successor = fixture.expected;
    successor.package_digest = registry_breg::postgres::test_package_digest("acting-for-2");
    successor.activation_id = registry_breg::postgres::test_activation_id("acting-for-2");
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_state
                    SET active_package_digest=$1, active_activation_id=$2::text::uuid WHERE singleton",
                &[&successor.package_digest, &successor.activation_id],
            )
            .await
            .unwrap(),
        1
    );
    let limit = &mut project["recordTypes"]["facility"]["batch"]["maximumBytes"];
    *limit = json!(limit.as_u64().unwrap() - 1);
    let changed = ActingForFixture::compile(&project);
    let (mut client, task) = fixture.database.connect_migration().await;
    let entries =
        registry_breg::postgres::settle_import_work_for_test(&mut client, &changed, &successor)
            .await
            .unwrap();
    let blocked: BTreeSet<String> = client
        .query(
            "SELECT run_id::text FROM registry_internal.registry_ingestion_runs WHERE status = 'blocked'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(blocked, BTreeSet::from([legacy_id, open_id.clone()]));
    assert_eq!(entries.len(), 2, "the activation records each block");
    task.abort();
    let fixture = ActingForFixture::serve(
        fixture.database,
        successor,
        changed,
        fixture.idp,
        Some(verifier),
        Some(MutationFaultPoint::AfterCommitBeforeResponseRelease),
    );
    let chunks = format!("{RUNS}/{open_id}/chunks?accessProfile=member");
    let (s, blocked, entries) = exchange(
        &fixture,
        Method::POST,
        &chunks,
        &org2,
        &member,
        Some(&chunk),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(blocked["code"], "ingestion.run-blocked");
    // The activation recorded the block, so the chunk leaves its refusal alone.
    assert_refusal(&entries);

    // Losing the response after commit must retain the basis on the unfinished entry.
    run_body["packageRevision"] = json!(fixture.expected.package_digest);
    for call_id in [None, Some("unfinished")] {
        let (s, lost, entries) = exchange(
            &fixture,
            Method::POST,
            &runs,
            &org2,
            &member,
            Some(&run_body),
            call_id,
        )
        .await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(lost["code"], "service.unavailable");
        assert_run(&entries, "create", "unfinished");
    }

    fixture.database.cleanup().await;
    assert!(
        unexpected.is_empty(),
        "unexpected ingestion answers: {unexpected:?}"
    );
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

    // The committed Apply audit names the recorded party, without a basis
    // since the steward did not name it, and records no membership rows.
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
    assert!(
        applies[0]["record"]["actingForReference"] == fixture.party_reference(&org),
        "{}",
        applies[0]
    );
    assert!(
        applies[0]["record"].get("basis").is_none(),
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

/// The member may close a facility for one party, and tidy any facility
/// through a grant that names no party.
fn unnarrowed_action_project() -> Value {
    let mut project = acting_for_project();
    project["actions"]["tidy-facility"] = project["actions"]["close-facility"].clone();
    // A profile open to everyone may not hold a write grant without a boundary.
    project["accessProfiles"]["member"]["requiredScopes"] = json!(["membership:use"]);
    project["accessProfiles"]["member"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "action": "tidy-facility", "operations": ["invoke"], "results": ["close"],
            "targets": [{"recordType": "facility", "rowBoundaries": "unrestricted"}]
        }));
    project
}

/// The party of a Record read binds the Actions reported beside it, as it
/// binds Invoke: one that cannot be narrowed to the party is refused.
#[tokio::test]
async fn real_postgres_acting_for_narrows_the_actions_beside_a_record() {
    let fixture = ActingForFixture::create_with(unnarrowed_action_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("inline-member", "membership:use");
    let org = fixture.create_org(&steward, "Inline Org", "ia-org").await;
    fixture
        .create_membership(&steward, &org, "inline-member", true, None, None, "ia-mem")
        .await;
    let (status, _, facility) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=steward",
            &steward,
            &[("idempotency-key", "ia-fac")],
            Some(json!({"data": {"organization": org, "label": "open"}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{facility}");
    let facility = facility["data"]["recordId"].as_str().unwrap().to_owned();
    let party = [("registry-acting-for", org.as_str())];

    let before = fixture.audit_capture.entries().len();
    let (status, _, record) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{facility}?accessProfile=member&include=actions"),
            &member,
            &party,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{record}");
    let answer = |action: &str| {
        record["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["action"] == action)
            .unwrap_or_else(|| panic!("{action} is reported: {record}"))["availability"]
            .clone()
    };
    assert_eq!(
        answer("close-facility"),
        json!({
            "available": true,
            "observedRevision": 1,
            "checked": ["authority", "guards", "plan", "write-boundary"],
            "notChecked": {"uniqueness": "dry-run"}
        })
    );
    assert_eq!(
        answer("tidy-facility"),
        json!({
            "available": false,
            "reason": "outside-boundary",
            "observedRevision": null,
            "checked": ["authority"],
            "notChecked": {
                "guards": "earlier-refusal",
                "plan": "earlier-refusal",
                "uniqueness": "dry-run",
                "identifiers": "dry-run"
            }
        })
    );
    let (status, _, refused) = fixture
        .send(
            Method::POST,
            "/v1/actions/tidy-facility/availability?accessProfile=member",
            &member,
            &party,
            Some(json!({"targetInput": "facility", "input": {"facility": facility}})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["code"], "request.acting-for-not-applicable");

    let entries = fixture.audit_capture.entries().split_off(before);
    let party_of = |operation: &str| {
        entries
            .iter()
            .map(|entry| &entry["record"])
            .find(|record| record["operationId"] == operation && record["phase"] == "terminal")
            .unwrap_or_else(|| panic!("{operation} is journalled"))["actingForReference"]
            .clone()
    };
    let read = party_of("records.facility.get");
    assert!(read.is_string(), "the read names its party");
    assert_eq!(party_of("actions.close-facility.availability"), read);

    // A List answers as the Record does. Without a party nothing is narrowed.
    let refused = json!({"available": false, "reason": "outside-boundary"});
    let open = json!({"available": true});
    for (headers, tidy) in [(&party[..], &refused), (&party[..0], &open)] {
        let (status, _, page) = fixture
            .send(
                Method::GET,
                "/v1/records/facilities?accessProfile=member&include=actions&actions=close-facility,tidy-facility",
                &member,
                headers,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "{page}");
        let listed = |action: &str| {
            items[0]["actions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["action"] == action)
                .unwrap_or_else(|| panic!("{action} is listed: {page}"))["availability"]
                .clone()
        };
        assert_eq!(listed("close-facility"), open, "{page}");
        assert_eq!(&listed("tidy-facility"), tidy, "{page}");
    }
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
async fn stated_immediate_action_checks_the_actor_on_target_conditions_and_invoke() {
    use registry_breg::audit::principal_pseudonym;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    const OTHER: &str = "actor-b";
    const RUN: &str = "rename-run";
    let mut project = service_member_project();
    project["actions"]["rename-facility"] = json!({
        "execution": {"mode": "immediate"},
        "inputs": [
            {"id": "facility", "type": "reference", "target": "facility",
             "required": true, "classification": "internal"},
            {"id": "label", "type": "string", "maximumLength": 80,
             "required": true, "classification": "internal"}
        ],
        "commitGuards": {"targets": [{"input": "facility", "revision": "unchanged"}]},
        "plan": {"type": "fixed", "effects": [{
            "id": "rename", "target": {"fromInput": "facility"},
            "operation": "patch", "set": {"label": {"fromInput": "label"}}
        }]}
    });
    let profile = &mut project["accessProfiles"]["service-member"];
    profile["requesterClients"] = json!(["test-service-client"]);
    profile["permissions"] = json!({"actions": [{
        "action": "rename-facility", "operations": ["invoke"], "results": ["rename"],
        "targets": [{"recordType": "facility",
                     "rowBoundaries": [{"field": "organization", "membership": "membership"}]}],
        "actingFor": {"sourceLabel": "directory"}
    }]});
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let party = fixture.create_org(&steward, "Org", "org").await;
    let (membership, etag) = fixture
        .create_membership(&steward, &party, ACTOR, true, None, None, "mem-actor")
        .await;
    let (other_membership, _) = fixture
        .create_membership(&steward, &party, OTHER, true, None, None, "mem-other")
        .await;
    let (status, _, created) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=steward",
            &steward,
            &[("idempotency-key", "seed")],
            Some(json!({"data": PartyCreate::data(&party)})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let facility = created["data"]["recordId"].as_str().unwrap();
    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    let member = hasher
        .audit_reference_hash("breg-record-v1", scope, &membership)
        .unwrap();

    let exchange = async |actor: &str,
                          attempt: u32,
                          invoke: Option<(&str, &str, &Value)>,
                          expected: StatusCode| {
        let attempt_header = attempt.to_string();
        let mut headers = vec![
            ("registry-acting-for", party.as_str()),
            ("registry-acting-for-actor", actor),
            ("registry-run-id", RUN),
            ("registry-run-step", "rename"),
            ("registry-run-attempt", attempt_header.as_str()),
        ];
        let (path, operation, request) = match invoke {
            None => (
                "/v1/actions/rename-facility/target-conditions?accessProfile=service-member",
                "actions.rename-facility.target-conditions",
                json!({"input": {"facility": facility}}),
            ),
            Some((key, label, conditions)) => {
                headers.push(("idempotency-key", key));
                (
                    "/v1/actions/rename-facility?accessProfile=service-member",
                    "actions.rename-facility.invoke",
                    json!({"input": {"facility": facility, "label": label},
                           "preconditions": conditions["preconditions"]}),
                )
            }
        };
        let before = fixture.audit_capture.entries().len();
        let (status, response_headers, body) = fixture
            .send(Method::POST, path, &service, &headers, Some(request))
            .await;
        assert_eq!(status, expected, "{operation}");
        assert!(!response_headers.contains_key("registry-acting-for-actor"));
        let entries = fixture.audit_capture.entries().split_off(before);
        assert_eq!(entries.len(), 2, "{operation}");
        let first = &entries[0]["record"];
        assert!(first["phase"] == "attempt");
        assert!(first["principalReference"] == principal);
        let last = &entries[1]["record"];
        for entry in &entries {
            let private = [
                SERVICE,
                "test-service-client",
                ACTOR,
                OTHER,
                RUN,
                &party,
                &membership,
                &other_membership,
                facility,
            ];
            assert!(
                assert_json_absent_strings(entry, private).is_ok(),
                "raw value in audit"
            );
            let record = &entry["record"];
            assert!(record["operationId"] == operation);
            assert!(record["sourceLabel"] == "directory");
            assert_stated_audit(record, scope, &party, actor, Some((RUN, "rename", attempt)));
        }
        if status.is_client_error() {
            let code = match status {
                StatusCode::CONFLICT => "idempotency.key-reused",
                StatusCode::FORBIDDEN => "acting-for.not-held",
                _ => unreachable!(),
            };
            assert!(body["code"] == code);
            assert!(body.get("results").is_none());
            assert!(last["phase"] == "refusal");
            assert!(last["principalReference"] == principal);
        } else if invoke.is_some() {
            assert!(body["actingFor"] == party);
            assert!(body["results"]["rename"]["recordId"] == facility);
            assert_eq!(body["results"]["rename"]["revision"], 2);
            assert!(last["phase"] == "terminal");
            assert!(last["principalReference"] == principal);
        } else {
            assert!(body["preconditions"]["facility"]["ifMatch"].is_string());
            assert!(last["phase"] == "terminal" && last["outcome"] == "returned");
        }
        (body, last.clone())
    };

    let (conditions, _) = exchange(ACTOR, 1, None, StatusCode::OK).await;
    let rename = Some(("rename-1", "Renamed", &conditions));
    let (receipt, commit) = exchange(ACTOR, 1, rename, StatusCode::OK).await;
    assert!(commit["outcome"] == "committed");
    assert!(
        commit["memberships"]
            == json!([{
                "recordType": "membership", "recordRevision": 1, "recordReference": member
            }])
    );

    let (replayed, retry) = exchange(ACTOR, 2, rename, StatusCode::OK).await;
    assert!(replayed == receipt, "stored Action receipt");
    assert!(retry["outcome"] == "replayed");
    exchange(OTHER, 2, rename, StatusCode::CONFLICT).await;

    // Prepare against the committed revision so only the mandate changes before invocation.
    let (current, _) = exchange(ACTOR, 2, None, StatusCode::OK).await;
    assert!(conditions["preconditions"] != current["preconditions"]);
    revoke_stated_membership(&fixture, &membership, &etag).await;
    exchange(ACTOR, 2, None, StatusCode::FORBIDDEN).await;
    let fresh = Some(("rename-2", "Refused", &current));
    exchange(ACTOR, 2, fresh, StatusCode::FORBIDDEN).await;
    exchange(ACTOR, 3, rename, StatusCode::FORBIDDEN).await;
    let (status, _, stored) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{facility}?accessProfile=steward"),
            &steward,
            &[],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stored["data"]["revisionId"], "2");
    assert_eq!(stored["data"]["domainData"]["label"], "Renamed");
    fixture.database.cleanup().await;
}

async fn stated_proposal_fixture() -> (ActingForFixture, String, (String, String)) {
    let mut project = service_member_project();
    let targets =
        project["accessProfiles"]["member"]["permissions"]["proposals"][0]["targets"].clone();
    let profile = &mut project["accessProfiles"]["service-member"];
    profile["requesterClients"] = json!(["test-service-client"]);
    profile["permissions"] = json!({
        "actions": [{
            "action": "propose-facility", "operations": ["start"], "targets": targets,
            "actingFor": {"sourceLabel": "directory"}
        }],
        "proposals": [{
            "action": "propose-facility", "party": "owner", "targets": targets,
            "operations": ["get", "list", "edit", "submit", "cancel"],
            "readableInputs": ["organization", "label"],
            "readableAttachments": ["support"],
            "writableAttachments": ["support"],
            "actingFor": {"sourceLabel": "clinic-follow-up"}
        }]
    });
    // The steward acts in its own right, without a party role or membership boundary.
    project["accessProfiles"]["steward"]["permissions"]["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("cancel"));
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let party = fixture.create_org(&steward, "Org", "org").await;
    let admit = async |actor: &str| {
        let key = format!("mem-{actor}");
        fixture
            .create_membership(&steward, &party, actor, true, None, None, &key)
            .await
    };
    let membership_a = admit("actor-a").await;
    admit("actor-b").await;
    (fixture, party, membership_a)
}

#[tokio::test]
async fn two_stated_actors_cannot_touch_each_others_proposal() {
    let (fixture, party, _) = stated_proposal_fixture().await;
    let service = fixture.service_token("svc-holder", "membership:service");
    let actors = [
        ("actor-a", "actor-b", "North Clinic"),
        ("actor-b", "actor-a", "South Clinic"),
    ];

    // Keep the trace fixed to compare the entire problem document.
    let request = async |actor: &str, path: &str, body: Option<Value>, etag: Option<&str>| {
        let mut headers = vec![
            ("registry-acting-for", party.as_str()),
            ("registry-acting-for-actor", actor),
            (
                "traceparent",
                "00-11111111111111111111111111111111-2222222222222222-01",
            ),
        ];
        let key = Uuid::new_v4().to_string();
        let method = if body.is_some() {
            headers.push(("idempotency-key", &key));
            Method::POST
        } else {
            Method::GET
        };
        if let Some(etag) = etag {
            headers.push(("if-match", etag));
        }
        let uri = format!("{path}?accessProfile=service-member");
        let response = fixture.send(method, &uri, &service, &headers, body).await;
        assert!(!response.1.contains_key("registry-acting-for-actor"));
        response
    };
    let read_draft = async |owner: &str, id: &str, label: &str| {
        let (status, headers, draft) =
            request(owner, &format!("/v1/proposals/{id}"), None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(draft["id"], id);
        assert_eq!(draft["state"], "draft");
        assert_eq!(draft["actingFor"], party);
        assert_eq!(
            draft["input"],
            json!({"organization": party, "label": label})
        );
        etag_of(&headers)
    };

    let mut drafts = Vec::new();
    for (owner, other, label) in actors {
        let (status, _, started) = request(
            owner,
            "/v1/actions/propose-facility/proposals",
            Some(json!({"input": {"organization": party, "label": label}})),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "Start: {}", started["code"]);
        let id = started["id"].as_str().unwrap();
        let etag = read_draft(owner, id, label).await;
        drafts.push((owner, other, label, id.to_owned(), etag));
    }

    let missing = Uuid::new_v4();
    for (owner, other, label, id, etag) in drafts {
        let (status, _, list) = request(owner, "/v1/proposals", None, None).await;
        assert_eq!(status, StatusCode::OK);
        let items = list["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], id);

        for (suffix, body) in [
            ("", None),
            (
                "/edit",
                Some(json!({"input": {"organization": party, "label": "Edited Clinic"}})),
            ),
            ("/submit", Some(json!({}))),
            ("/cancel", Some(json!({}))),
        ] {
            let current = body.as_ref().map(|_| etag.as_str());
            let hidden = format!("/v1/proposals/{id}{suffix}");
            let absent = format!("/v1/proposals/{missing}{suffix}");
            let (status, headers, problem) = request(other, &hidden, body.clone(), current).await;
            let (missing_status, missing_headers, missing_problem) =
                request(other, &absent, body, current).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{suffix}");
            assert_eq!(status, missing_status, "{suffix}");
            assert_eq!(problem["code"], "resource.not-found");
            let private = [owner, other, &party, &id, label, &etag];
            assert!(assert_json_absent_strings(&problem, private).is_ok());
            assert_eq!(problem, missing_problem, "{suffix}");
            assert!(!headers.contains_key("etag"));
            for name in ["content-type", "cache-control", "etag"] {
                assert_eq!(headers.get(name), missing_headers.get(name), "{suffix}");
            }
        }
        assert_eq!(read_draft(owner, &id, label).await, etag);
    }
    fixture.database.cleanup().await;
}

fn assert_stated_audit(
    record: &Value,
    scope: &str,
    party: &str,
    actor: &str,
    run: Option<(&str, &str, u32)>,
) {
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let reference =
        |class: &str, value: &str| hasher.audit_reference_hash(class, scope, value).unwrap();
    let party_reference =
        registry_breg::audit::acting_for_reference(&hasher, scope, party.parse().unwrap()).unwrap();
    assert!(record["basis"] == "service-stated", "statement basis");
    assert!(record["selectedAccessProfile"] == "service-member");
    assert!(record["actingForReference"] == party_reference);
    assert!(record["clientReference"] == reference("breg-client-v1", "test-service-client"));
    assert!(record["actorReference"] == reference("breg-actor-v1", actor));
    if let Some((run_id, step, attempt)) = run {
        assert!(record["runReference"] == reference("breg-run-v1", run_id));
        assert!(record["runStep"] == step);
        assert!(record["runAttempt"] == attempt);
    } else {
        for field in ["runReference", "runStep", "runAttempt"] {
            assert!(record.get(field).is_none(), "{field}");
        }
    }
    if record["phase"] == "refusal" || record["outcome"] == "refused" {
        assert!(record.get("memberships").is_none());
    }
}

// The usual echo assertion prints header values on mismatch. Keep failures value-free.
async fn stated_proposal_request(
    fixture: &ActingForFixture,
    service: &str,
    party: &str,
    actor: &str,
    id: Option<&str>,
    run: Option<(&str, &str, u32)>,
) -> axum::response::Response {
    use tower::ServiceExt as _;

    let (mut request, body) = match id {
        None => (
            Request::post("/v1/actions/propose-facility/proposals")
                .header("content-type", "application/json")
                .header("idempotency-key", "audit-start"),
            Body::from(json!({"input": {"organization": party, "label": "Clinic"}}).to_string()),
        ),
        Some(id) => (Request::get(format!("/v1/proposals/{id}")), Body::empty()),
    };
    request = request
        .header("authorization", format!("Bearer {service}"))
        .header("registry-acting-for", party)
        .header("registry-acting-for-actor", actor);
    if let Some((run_id, step, attempt)) = run {
        request = request
            .header("registry-run-id", run_id)
            .header("registry-run-step", step)
            .header("registry-run-attempt", attempt.to_string());
    }
    fixture
        .app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap()
}

fn proposal_actor_reference(fixture: &ActingForFixture, principal: &str) -> String {
    use registry_breg::idempotency::EMBEDDED_CALLER_ISSUER;

    ActingForFixture::audit_profile()
        .key_hasher()
        .audit_reference_hash(
            "breg-proposal-actor-v1",
            &fixture.expected.database_id,
            &json!({"issuer": EMBEDDED_CALLER_ISSUER, "principal": principal}).to_string(),
        )
        .unwrap()
}

#[tokio::test]
async fn stated_actor_never_changes_the_principal_for_ownership_claims_or_attachments() {
    use tower::ServiceExt as _;

    const SERVICE: &str = "svc-holder";
    const NOTE: &str = "supporting note";
    let (fixture, party, _) = stated_proposal_fixture().await;
    let service = fixture.service_token(SERVICE, "membership:service");
    let other_service = fixture.service_token("svc-other", "membership:service");
    let started = stated_proposal_request(&fixture, &service, &party, "actor-a", None, None).await;
    assert_eq!(started.status(), StatusCode::CREATED);
    let etag = etag_of(started.headers());
    let draft = stated_record_body(started, &party).await;
    let id = Uuid::parse_str(draft["id"].as_str().unwrap()).unwrap();
    let path = format!("/v1/proposals/{id}/attachments/support?accessProfile=service-member");
    let request = |token: &str, actor: &str| {
        Request::builder()
            .header("authorization", format!("Bearer {token}"))
            .header("registry-acting-for", &party)
            .header("registry-acting-for-actor", actor)
    };
    let upload = request(&service, "actor-a")
        .method(Method::PATCH)
        .uri(&path)
        .header("content-type", "text/plain")
        .header("if-match", etag)
        .header("idempotency-key", "upload-support")
        .body(Body::from(NOTE))
        .unwrap();
    let uploaded = fixture.app.clone().oneshot(upload).await.unwrap();
    assert_eq!(uploaded.status(), StatusCode::OK);

    // The slot records the uploader. The Proposal owns access to the bytes.
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT uploaded_by FROM registry_internal.registry_proposal_attachments
             WHERE proposal_id = $1 AND submission_version = 1 AND slot_id = 'support'",
            &[&id],
        )
        .await
        .unwrap();
    assert!(row.get::<_, &str>(0) == proposal_actor_reference(&fixture, SERVICE));

    let download = async |token: &str, actor: &str| {
        let get = request(token, actor)
            .uri(format!("{path}&submissionVersion=1"))
            .body(Body::empty())
            .unwrap();
        fixture.app.clone().oneshot(get).await.unwrap()
    };
    // Both actors hold a mandate for this party. Vary one part of the owner at a time.
    for (token, actor) in [(&service, "actor-b"), (&other_service, "actor-a")] {
        let hidden = download(token, actor).await;
        assert_eq!(hidden.status(), StatusCode::NOT_FOUND);
        let problem = stated_record_body(hidden, &party).await;
        assert!(problem["code"] == "resource.not-found");
    }
    let original = download(&service, "actor-a").await;
    assert_eq!(original.status(), StatusCode::OK);
    let bytes = to_bytes(original.into_body(), NOTE.len()).await.unwrap();
    assert!(bytes.as_ref() == NOTE.as_bytes());
    fixture.database.cleanup().await;
}

/// A file is the caller's own only under the stated actor its upload
/// recorded, both absent counting as equal. Any other file of a submitted
/// Proposal is a read of its targets under the caller's Record read rule,
/// and this service profile holds no Record grant.
#[tokio::test]
async fn a_stated_file_is_own_only_under_the_stated_actor_that_attached_it() {
    use tower::ServiceExt as _;

    const NOTE: &str = "stated supporting note";
    let (fixture, party, _) = stated_proposal_fixture().await;
    let service = fixture.service_token("svc-holder", "membership:service");
    let started = stated_proposal_request(&fixture, &service, &party, "actor-a", None, None).await;
    assert_eq!(started.status(), StatusCode::CREATED);
    let etag = etag_of(started.headers());
    let draft = stated_record_body(started, &party).await;
    let id = Uuid::parse_str(draft["id"].as_str().unwrap()).unwrap();
    let request = |method: Method, uri: String| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {service}"))
            .header("registry-acting-for", &party)
            .header("registry-acting-for-actor", "actor-a")
    };
    let path = format!("/v1/proposals/{id}/attachments/support?accessProfile=service-member");
    let upload = request(Method::PATCH, path.clone())
        .header("content-type", "text/plain")
        .header("if-match", etag)
        .header("idempotency-key", "stated-own-upload")
        .body(Body::from(NOTE))
        .unwrap();
    let uploaded = fixture.app.clone().oneshot(upload).await.unwrap();
    assert_eq!(uploaded.status(), StatusCode::OK);
    let submit = request(
        Method::POST,
        format!("/v1/proposals/{id}/submit?accessProfile=service-member"),
    )
    .header("content-type", "application/json")
    .header("if-match", etag_of(uploaded.headers()))
    .header("idempotency-key", "stated-own-submit")
    .body(Body::from("{}"))
    .unwrap();
    assert_eq!(
        fixture.app.clone().oneshot(submit).await.unwrap().status(),
        StatusCode::OK
    );

    let stated_reference = |actor: &str| {
        ActingForFixture::audit_profile()
            .key_hasher()
            .audit_reference_hash(
                "breg-proposal-stated-actor-v1",
                &fixture.expected.database_id,
                actor,
            )
            .unwrap()
    };
    let stored = fixture
        .database
        .admin
        .query_one(
            "SELECT uploaded_by_stated_actor FROM registry_internal.registry_proposal_attachments
             WHERE proposal_id = $1 AND submission_version = 1 AND slot_id = 'support'",
            &[&id],
        )
        .await
        .unwrap();
    assert!(stored.get::<_, Option<String>>(0) == Some(stated_reference("actor-a")));
    let record = async |reference: Option<String>| {
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_attachments
                    SET uploaded_by_stated_actor = $2 WHERE proposal_id = $1",
                &[&id, &reference],
            )
            .await
            .unwrap();
    };
    let download = async || {
        let get = request(Method::GET, format!("{path}&submissionVersion=1"))
            .body(Body::empty())
            .unwrap();
        fixture.app.clone().oneshot(get).await.unwrap().status()
    };
    assert_eq!(download().await, StatusCode::OK);
    // Recorded under another stated actor, or under none while this request
    // states one: not the caller's own, and no Record grant reads the target.
    for reference in [Some(stated_reference("actor-b")), None] {
        record(reference).await;
        assert_eq!(download().await, StatusCode::NOT_FOUND);
    }
    record(Some(stated_reference("actor-a"))).await;
    assert_eq!(download().await, StatusCode::OK);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn audit_records_actor_reference_basis_label_and_run() {
    use registry_breg::audit::principal_pseudonym;

    const SERVICE: &str = "svc-holder";
    let (fixture, party, (membership, _)) = stated_proposal_fixture().await;
    let service = fixture.service_token(SERVICE, "membership:service");
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let scope = &fixture.expected.activation_id;
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    // Proposal reads use the database-scoped actor. Start commits use the Action revision.
    let reader = proposal_actor_reference(&fixture, SERVICE);
    let member = hasher
        .audit_reference_hash("breg-record-v1", scope, &membership)
        .unwrap();

    let exchange = async |actor: &str,
                          id: Option<&str>,
                          run: Option<(&str, &str, u32)>,
                          status: StatusCode| {
        let label = match id {
            None => "directory",
            Some(_) => "clinic-follow-up",
        };
        let before = fixture.audit_capture.entries().len();
        let response = stated_proposal_request(&fixture, &service, &party, actor, id, run).await;
        assert_eq!(response.status(), status);
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let entries = fixture.audit_capture.entries().split_off(before);
        if matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND) {
            assert_eq!(entries.len(), 1);
            let record = &entries[0]["record"];
            assert!(record["phase"] == "refusal");
            if status == StatusCode::NOT_FOUND {
                assert!(body["code"] == "resource.not-found");
                assert!(record.get("actionId").is_none());
                assert!(assert_json_absent_strings(&entries[0], [id.unwrap()]).is_ok());
            } else {
                assert!(body["code"] == "acting-for.not-held");
            }
        } else {
            assert_eq!(entries.len(), 2);
            assert!(entries[0]["record"]["phase"] == "attempt");
            let terminal = &entries[1]["record"];
            assert!(terminal["phase"] == "terminal");
            if id.is_some() {
                assert!(terminal["outcome"] == "returned");
                assert!(terminal["principalReference"] == reader);
            } else {
                let revision = body["actionRevision"].as_str().unwrap();
                let writer = principal_pseudonym(&hasher, revision, SERVICE, None).unwrap();
                assert!(terminal["outcome"] == "committed");
                assert!(terminal["principalReference"] == writer);
                assert!(
                    terminal["memberships"]
                        == json!([{
                            "recordType": "membership", "recordRevision": 1, "recordReference": member,
                        }])
                );
            }
        }
        assert!(entries[0]["record"]["principalReference"] == principal);
        for entry in &entries {
            let private = [
                "actor-a",
                "actor-b",
                "actor-c",
                "clinic-run",
                "other-run",
                &party,
                &membership,
            ];
            assert!(
                assert_json_absent_strings(entry, private).is_ok(),
                "raw value in audit"
            );
            let record = &entry["record"];
            assert_stated_audit(record, scope, &party, actor, run);
            assert!(record["sourceLabel"] == label, "grant label");
        }
        body
    };

    let started = exchange(
        "actor-a",
        None,
        Some(("clinic-run", "file", 1)),
        StatusCode::CREATED,
    )
    .await;
    let id = Some(started["id"].as_str().unwrap());
    let observe = Some(("clinic-run", "observe", 2));
    exchange("actor-a", id, observe, StatusCode::OK).await;
    exchange("actor-a", id, None, StatusCode::OK).await;
    // Both actors hold a mandate for the party, but only actor-a owns this Proposal.
    exchange("actor-b", id, observe, StatusCode::NOT_FOUND).await;
    // Vary the actor alone, then the run alone. This actor never held a mandate.
    exchange("actor-c", id, observe, StatusCode::FORBIDDEN).await;
    exchange(
        "actor-c",
        id,
        Some(("other-run", "observe", 2)),
        StatusCode::FORBIDDEN,
    )
    .await;
    fixture.database.cleanup().await;
}

async fn assert_stated_proposal_refusal(
    held: usize,
    labels: [&str; 2],
    expected_label: Option<&str>,
) {
    use registry_breg::audit::principal_pseudonym;
    use registry_breg::problem::ProblemCode;

    let mut project = service_member_project();
    let targets =
        project["accessProfiles"]["member"]["permissions"]["proposals"][0]["targets"].clone();
    let grant = |action: &str, label: &str| {
        json!({
            "action": action, "party": "owner", "targets": targets,
            "operations": ["get"], "actingFor": {"sourceLabel": label}
        })
    };
    let profile = &mut project["accessProfiles"]["service-member"];
    profile["requesterClients"] = json!(["test-service-client"]);
    profile["permissions"] = json!({"proposals": [
        grant("propose-facility", labels[0]),
        grant("propose-move", labels[1])
    ]});
    if held > 0 {
        // Actions are probed in order: propose-facility, then propose-move.
        // Give the other profile the empty source first or the held source last.
        // In both cases the first held profile must be service-member.
        let (index, source) = match held {
            1 => (0, "task-gated-membership"),
            2 => (1, "membership"),
            _ => panic!("only two grants"),
        };
        let mut other = profile.clone();
        let mut grant = profile["permissions"]["proposals"]
            .as_array_mut()
            .unwrap()
            .remove(index);
        for target in grant["targets"].as_array_mut().unwrap() {
            target["rowBoundaries"][0]["membership"] = json!(source);
        }
        other["permissions"]["proposals"] = json!([grant]);
        project["accessProfiles"]["other-service"] = other;
        project["recordTypes"][source]["membership"]["profiles"]
            .as_array_mut()
            .unwrap()
            .push(json!("other-service"));
    }
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let party = fixture.create_org(&steward, "Org", "org").await;
    let service = fixture.service_token("svc-holder", "membership:service");
    let id = Uuid::new_v4().to_string();
    let run = ("clinic-run", "observe", 2);

    let membership = if held == 0 {
        // Neither grant admits the actor. Even a lookup that discarded its result
        // would block on this lock and fail the request.
        fixture
            .database
            .admin
            .batch_execute(
                "BEGIN; LOCK TABLE registry_internal.registry_proposal_state IN ACCESS EXCLUSIVE MODE",
            )
            .await
            .unwrap();
        None
    } else {
        let (membership, _) = fixture
            .create_membership(&steward, &party, "actor-c", true, None, None, "mem-c")
            .await;
        Some(membership)
    };
    let read =
        || stated_proposal_request(&fixture, &service, &party, "actor-c", Some(&id), Some(run));
    let before = fixture.audit_capture.entries().len();
    let response = read().await;
    let entries = fixture.audit_capture.entries().split_off(before);
    let (status, code, name) = if held == 0 {
        fixture
            .database
            .admin
            .batch_execute("ROLLBACK")
            .await
            .unwrap();
        (
            StatusCode::FORBIDDEN,
            ProblemCode::ActingForNotHeld,
            "acting-for.not-held",
        )
    } else {
        // Capture drains detached writes too. A failed append proves the
        // refusal must complete before the concealed answer can be released.
        fixture
            .audit_capture
            .fail_on(registry_breg::audit::AUDIT_SCHEMA, "refusal");
        let failed = read().await;
        assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(fixture.audit_capture.matched_refusal_count(), 1);
        let bytes = to_bytes(failed.into_body(), 1024 * 1024).await.unwrap();
        let problem: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(problem["code"] == "source.unavailable");
        (
            StatusCode::NOT_FOUND,
            ProblemCode::ResourceNotFound,
            "resource.not-found",
        )
    };
    fixture.database.cleanup().await;

    assert_eq!(response.status(), status);
    for name in ["etag", "registry-acting-for", "registry-acting-for-actor"] {
        assert!(!response.headers().contains_key(name));
    }
    assert_eq!(entries.len(), 1);
    let record = &entries[0]["record"];
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let problem: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        problem
            == json!({
                "type": code.type_uri(), "title": code.title(), "status": status.as_u16(),
                "detail": code.description(), "code": name, "traceId": record["traceId"]
            }),
        "unchanged refusal disclosure"
    );

    assert!(record["phase"] == "refusal");
    assert!(record["operationId"] == "proposals.get");
    assert!(record.get("actionId").is_none());
    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, "svc-holder", None).unwrap();
    assert!(record["principalReference"] == principal);
    assert_stated_audit(record, scope, &party, "actor-c", Some(run));
    let private = [
        &id,
        &party,
        &service,
        "svc-holder",
        "test-service-client",
        "actor-c",
        run.0,
    ];
    let forbidden = private.into_iter().chain(membership.as_deref()).chain(
        labels
            .into_iter()
            .filter(|label| Some(*label) != expected_label),
    );
    assert!(assert_json_absent_strings(&entries[0], forbidden).is_ok());
    match expected_label {
        Some(label) => assert!(record["sourceLabel"] == label, "shared grant label"),
        None => assert!(record.get("sourceLabel").is_none()),
    }
}

#[tokio::test]
async fn a_refusal_before_lookup_records_the_shared_source_label() {
    assert_stated_proposal_refusal(0, ["clinic-follow-up"; 2], Some("clinic-follow-up")).await;
}

#[tokio::test]
async fn a_refusal_before_lookup_with_two_labels_records_none() {
    assert_stated_proposal_refusal(0, ["clinic-follow-up", "move-follow-up"], None).await;
}

#[tokio::test]
async fn a_missing_proposal_records_only_the_held_grant() {
    assert_stated_proposal_refusal(
        1,
        ["clinic-follow-up", "move-follow-up"],
        Some("move-follow-up"),
    )
    .await;
}

#[tokio::test]
async fn a_missing_proposal_records_the_shared_held_label() {
    assert_stated_proposal_refusal(2, ["clinic-follow-up"; 2], Some("clinic-follow-up")).await;
}

#[tokio::test]
async fn a_missing_proposal_with_two_held_labels_records_none() {
    assert_stated_proposal_refusal(2, ["clinic-follow-up", "move-follow-up"], None).await;
}

#[tokio::test]
async fn a_second_attempt_with_other_run_headers_replays_the_stored_answer() {
    let (fixture, party, (membership, _)) = stated_proposal_fixture().await;
    let service = fixture.service_token("svc-holder", "membership:service");
    let start = async |run: (&str, &str, u32)| {
        let response =
            stated_proposal_request(&fixture, &service, &party, "actor-a", None, Some(run)).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let etag = etag_of(response.headers());
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (etag, bytes)
    };

    let before = fixture.audit_capture.entries().len();
    let started = start(("clinic-run", "file", 1)).await;
    let draft: Value = serde_json::from_slice(&started.1).unwrap();
    let id = draft["id"].as_str().unwrap();
    let after_start = fixture.audit_capture.entries().len();
    let retry = ("other-run", "retry", 2);
    let replay = start(retry).await;
    assert!(replay == started, "stored Start ETag and body");
    let operation = "proposals.propose-facility.start";
    assert_eq!(fixture.committed(operation).len(), 1);

    let mut entries = fixture.audit_capture.entries();
    let terminal = &entries[after_start..].last().expect("replay audit")["record"];
    assert_stated_audit(
        terminal,
        &fixture.expected.activation_id,
        &party,
        "actor-a",
        Some(retry),
    );
    assert!(terminal["sourceLabel"] == "directory", "Start grant label");
    let private = [
        party.as_str(),
        &membership,
        &service,
        "actor-a",
        "svc-holder",
        "test-service-client",
        "clinic-run",
        "other-run",
        "audit-start",
        "Clinic",
    ];
    for (offset, entry) in entries[before..].iter().enumerate() {
        for (index, value) in private.iter().enumerate() {
            assert!(
                assert_json_absent_strings(entry, [value]).is_ok(),
                "raw value in audit entry {}, private index {index}",
                offset + 1
            );
        }
    }

    // Only the two terminal Start references may name the authorized Proposal.
    let revision = draft["revision"].as_u64().unwrap();
    let reference = format!("proposal:{id}:{revision}");
    for (range, outcome) in [
        (before..after_start, "committed"),
        (after_start..entries.len(), "replayed"),
    ] {
        let terminal = &mut entries[range].last_mut().expect("Start audit")["record"];
        assert!(terminal["phase"] == "terminal");
        assert!(terminal["operationId"] == operation);
        assert!(terminal["outcome"] == outcome);
        assert!(
            terminal["applicationReference"].take() == reference,
            "{outcome} Start application reference"
        );
    }
    for (offset, entry) in entries[before..].iter().enumerate() {
        assert!(
            assert_json_absent_strings(entry, [id]).is_ok(),
            "raw Proposal id in audit entry {}",
            offset + 1
        );
    }
    fixture.database.cleanup().await;
}

async fn assert_refused_start_replay(
    fixture: &ActingForFixture,
    party: &str,
    started: axum::response::Response,
    refused: axum::response::Response,
    code: &str,
) {
    let etag = etag_of(started.headers());
    let bytes = to_bytes(started.into_body(), 1024 * 1024).await.unwrap();
    let draft: Value = serde_json::from_slice(&bytes).unwrap();
    let id = draft["id"].as_str().unwrap();

    for header in [
        "etag",
        "location",
        "registry-acting-for",
        "registry-acting-for-actor",
    ] {
        assert!(!refused.headers().contains_key(header));
    }
    let bytes = to_bytes(refused.into_body(), 1024 * 1024).await.unwrap();
    let problem: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(problem["code"] == code);
    let private = [
        id,
        &etag,
        party,
        "Clinic",
        "actor-a",
        "actor-b",
        "audit-start",
    ];
    assert!(assert_json_absent_strings(&problem, private).is_ok());

    // query_one requires the original draft to be the only Proposal.
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT proposal_id::text, state, workflow_revision
             FROM registry_internal.registry_proposal_state",
            &[],
        )
        .await
        .unwrap();
    assert!(row.get::<_, &str>(0) == id);
    assert!(row.get::<_, &str>(1) == "draft");
    assert!(row.get::<_, i64>(2) == draft["revision"].as_i64().unwrap());
    assert_eq!(
        fixture.committed("proposals.propose-facility.start").len(),
        1
    );
}

async fn revoke_stated_membership(fixture: &ActingForFixture, membership: &str, etag: &str) {
    let steward = fixture.token("steward", "records:manage membership:use");
    let (status, _, _) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/memberships/{membership}?accessProfile=steward"),
            &steward,
            &[("idempotency-key", "revoke-a"), ("if-match", etag)],
            Some(json!([{"op": "replace", "path": "/data/active", "value": false}])),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn replay_with_another_actor_is_refused() {
    let (fixture, party, _) = stated_proposal_fixture().await;
    let service = fixture.service_token("svc-holder", "membership:service");
    let start = async |actor: &str| {
        stated_proposal_request(&fixture, &service, &party, actor, None, None).await
    };
    let started = start("actor-a").await;
    assert_eq!(started.status(), StatusCode::CREATED);

    // Both actors hold a current mandate for the same party.
    let refused = start("actor-b").await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_refused_start_replay(&fixture, &party, started, refused, "idempotency.key-reused").await;
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn replay_after_revocation_is_refused() {
    let (fixture, party, (membership, etag)) = stated_proposal_fixture().await;
    let service = fixture.service_token("svc-holder", "membership:service");
    let start = || stated_proposal_request(&fixture, &service, &party, "actor-a", None, None);
    let started = start().await;
    assert_eq!(started.status(), StatusCode::CREATED);

    revoke_stated_membership(&fixture, &membership, &etag).await;
    let refused = start().await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_refused_start_replay(&fixture, &party, started, refused, "acting-for.not-held").await;
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn proposal_read_under_a_statement_answers_not_held_after_revocation() {
    let (fixture, party, (membership, etag)) = stated_proposal_fixture().await;
    let service = fixture.service_token("svc-holder", "membership:service");
    let start = async |actor: &str, run: &str, step: &str, attempt: &str| {
        fixture
            .send(
                Method::POST,
                "/v1/actions/propose-facility/proposals?accessProfile=service-member",
                &service,
                &[
                    ("registry-acting-for", &party),
                    ("registry-acting-for-actor", actor),
                    ("registry-run-id", run),
                    ("registry-run-step", step),
                    ("registry-run-attempt", attempt),
                    ("idempotency-key", "start-clinic"),
                ],
                Some(json!({"input": {"organization": party, "label": "North Clinic"}})),
            )
            .await
    };
    let read = async |id: &str| {
        fixture
            .send(
                Method::GET,
                &format!("/v1/proposals/{id}?accessProfile=service-member"),
                &service,
                &[
                    ("registry-acting-for", &party),
                    ("registry-acting-for-actor", "actor-a"),
                    ("registry-run-id", "clinic-run"),
                    ("registry-run-step", "observe"),
                    ("registry-run-attempt", "2"),
                    (
                        "traceparent",
                        "00-11111111111111111111111111111111-2222222222222222-01",
                    ),
                ],
                None,
            )
            .await
    };

    let (status, headers, started) = start("actor-a", "clinic-run", "file", "1").await;
    assert_eq!(status, StatusCode::CREATED, "Start: {}", started["code"]);
    let id = started["id"].as_str().unwrap();
    let (status, _, draft) = read(id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(draft["id"], id);

    // Both actors hold the party. The binding includes the actor and excludes run metadata.
    let (status, _, conflict) = start("actor-b", "clinic-run", "file", "1").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["code"], "idempotency.key-reused");
    assert!(assert_json_absent_strings(&conflict, [id, "North Clinic"]).is_ok());
    let (status, replay_headers, replay) = start("actor-a", "other-run", "retry", "3").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(replay, started);
    assert_eq!(etag_of(&replay_headers), etag_of(&headers));

    // Leave B's mandate active while revoking A's only mandate.
    revoke_stated_membership(&fixture, &membership, &etag).await;

    let assert_not_held = |before: usize, response, step: &str, attempt: u32| {
        let (status, headers, problem): (StatusCode, axum::http::HeaderMap, Value) = response;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(problem["code"], "acting-for.not-held");
        assert!(!headers.contains_key("etag"));
        assert!(!headers.contains_key("registry-acting-for-actor"));
        let private = [
            id,
            "North Clinic",
            &party,
            "actor-a",
            "clinic-run",
            "start-clinic",
        ];
        assert!(assert_json_absent_strings(&problem, private).is_ok());
        let entries = fixture.audit_capture.entries();
        let record = &entries[before..].last().expect("refusal audit")["record"];
        assert!(record["phase"] == "refusal" || record["outcome"] == "refused");
        assert_stated_audit(
            record,
            &fixture.expected.activation_id,
            &party,
            "actor-a",
            Some(("clinic-run", step, attempt)),
        );
        assert!(assert_json_absent_strings(record, private).is_ok());
        problem
    };
    let refused_read = async |target: &str| {
        let before = fixture.audit_capture.entries().len();
        assert_not_held(before, read(target).await, "observe", 2)
    };
    let existing = refused_read(id).await;
    let missing = refused_read(&Uuid::new_v4().to_string()).await;
    assert_eq!(existing, missing);

    let before = fixture.audit_capture.entries().len();
    let retry = start("actor-a", "clinic-run", "file", "1").await;
    assert_not_held(before, retry, "file", 1);
    assert_eq!(
        fixture.committed("proposals.propose-facility.start").len(),
        1
    );
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn steward_cancels_a_party_draft_after_revocation_blocks_stated_submit() {
    let (fixture, party, (membership, membership_etag)) = stated_proposal_fixture().await;
    let service = fixture.service_token("svc-holder", "membership:service");
    let steward = fixture.token("steward", "records:manage membership:use");
    let start = stated_proposal_request(&fixture, &service, &party, "actor-a", None, None).await;
    assert_eq!(start.status(), StatusCode::CREATED);
    let start_etag = etag_of(start.headers());
    let bytes = to_bytes(start.into_body(), 1024 * 1024).await.unwrap();
    let started: Value = serde_json::from_slice(&bytes).unwrap();
    let id = started["id"].as_str().unwrap();

    let (status, _, _) = fixture
        .send(
            Method::PATCH,
            &format!("/v1/records/memberships/{membership}?accessProfile=steward"),
            &steward,
            &[
                ("idempotency-key", "revoke-a"),
                ("if-match", &membership_etag),
            ],
            Some(json!([{"op": "replace", "path": "/data/active", "value": false}])),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, problem) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/submit?accessProfile=service-member"),
            &service,
            &[
                ("registry-acting-for", &party),
                ("registry-acting-for-actor", "actor-a"),
                ("idempotency-key", "submit"),
                ("if-match", &start_etag),
            ],
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(problem["code"] == "acting-for.not-held");

    let read_as_steward = async |state: &str| {
        let (status, headers, proposal) = fixture
            .send(
                Method::GET,
                &format!("/v1/proposals/{id}?accessProfile=steward"),
                &steward,
                &[],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(proposal["id"] == id);
        assert!(proposal["actingFor"] == party);
        assert!(proposal["state"] == state);
        etag_of(&headers)
    };
    let etag = read_as_steward("draft").await;
    let (status, _, _) = fixture
        .send(
            Method::POST,
            &format!("/v1/proposals/{id}/cancel?accessProfile=steward"),
            &steward,
            &[("idempotency-key", "staff-cancel"), ("if-match", &etag)],
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    read_as_steward("cancelled").await;
    fixture.database.cleanup().await;
}

fn stated_record_project() -> Value {
    let mut project = service_member_project();
    // Keep the bounded organization read needed to write a facility reference.
    let mut records = project["accessProfiles"]["member"]["permissions"]["records"].clone();
    for grant in records.as_array_mut().unwrap() {
        let label = if grant["recordType"] == "facility" {
            "directory"
        } else {
            "organization-lookup"
        };
        grant["actingFor"] = json!({"sourceLabel": label});
    }
    let profile = &mut project["accessProfiles"]["service-member"];
    profile["requesterClients"] = json!(["test-service-client"]);
    profile["permissions"]["records"] = records;
    project
}

fn relationship_project() -> Value {
    let mut project = super::membership_fixture::source("facility");
    project["package"] = json!({"sourceRevision": "membership-path"});
    project["recordTypes"]["organization"]["readPaths"] = json!([{
        "id": "sites", "route": "sites", "through": "assignment", "to": "facility"
    }]);
    project["recordTypes"]["assignment"] = json!({
        "primaryDataset": "test-dataset", "route": "assignments", "mutationMode": "mutable",
        "fields": [
            {"id": "organization", "type": "reference", "target": "organization", "classification": "internal"},
            {"id": "facility", "type": "reference", "target": "facility", "classification": "internal"}
        ]
    });
    let steward = &mut project["accessProfiles"]["steward"];
    steward["principalClaim"] = json!("sub");
    steward["permissions"]["records"].as_array_mut().unwrap().push(json!({
        "recordType": "assignment", "operations": ["create", "get"], "rowBoundaries": "unrestricted",
        "readableFields": ["organization", "facility"], "writableFields": ["organization", "facility"]
    }));

    // Neither reader can list organizations or read facilities directly.
    let mut root = json!({
        "recordType": "organization", "operations": ["get"], "readableFields": ["name"],
        "rowBoundaries": [{"field": "id", "membership": "membership"}],
        "readPaths": [{"path": "sites", "readableFields": ["label"]}]
    });
    project["accessProfiles"]["member"] = json!({
        "principalClaim": "sub", "actorKind": "human", "requiredScopes": ["membership:use"],
        "permissions": {"records": [root]}
    });
    root["actingFor"] = json!({"sourceLabel": "directory"});
    project["accessProfiles"]["service-member"] = json!({
        "principalClaim": "sub", "actorKind": "service", "requiredScopes": ["membership:use"],
        "requesterClients": ["test-service-client"], "permissions": {"records": [root]}
    });
    project["recordTypes"]["membership"]["membership"]["profiles"] =
        json!(["member", "service-member"]);
    project
}

#[tokio::test]
async fn relationship_list_checks_the_root_mandate_under_each_party_basis() {
    const ACTOR: &str = "member-path";
    let (signer, verifier) = party_call_keys();
    let fixture =
        ActingForFixture::create_with_verifier(relationship_project(), Some(verifier)).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token(ACTOR, "membership:use");
    let service = fixture.service_token("directory-service", "membership:use");
    let seed = async |label: &str| {
        let org = fixture
            .create_org(&steward, label, &format!("org-{label}"))
            .await;
        let membership = fixture
            .create_membership(
                &steward,
                &org,
                ACTOR,
                true,
                None,
                None,
                &format!("member-{label}"),
            )
            .await;
        let (site, _) = super::create(
            &fixture.app,
            "facilities",
            json!({"organization": org, "label": label}),
            &format!("site-{label}"),
            &steward,
        )
        .await;
        super::create(
            &fixture.app,
            "assignments",
            json!({"organization": org, "facility": site}),
            &format!("link-{label}"),
            &steward,
        )
        .await;
        (org, site, membership)
    };
    let (party, site, (membership, etag)) = seed("north").await;
    let (other, other_site, _) = seed("south").await;
    let input = party_call("list-sites", &fixture.idp.issuer(), ACTOR, &party);
    let signed = signer.sign(&input, &member, 60).await.unwrap();
    let acting_for = ("registry-acting-for", party.as_str());
    let cases = [
        ("own-token", "member", &member, vec![acting_for]),
        (
            "person-context",
            "member",
            &member,
            vec![acting_for, (TXN_TOKEN_HEADER, signed.as_str())],
        ),
        (
            "service-stated",
            "service-member",
            &service,
            vec![acting_for, ("registry-acting-for-actor", ACTOR)],
        ),
    ];
    let list = async |root: &str, profile: &str, token: &str, headers: &[(&str, &str)]| {
        let uri = format!("/v1/records/organizations/{root}/sites?accessProfile={profile}");
        let (status, _, body) = fixture.send(Method::GET, &uri, token, headers, None).await;
        (status, body)
    };
    let projected = |body: &Value, id: &str, label: &str| {
        body["items"].as_array().is_some_and(|items| {
            items.len() == 1
                && items[0]["recordId"] == id
                && items[0]["domainData"] == json!({"label": label})
        })
    };
    let mut unexpected = Vec::new();
    for (basis, profile, token, headers) in &cases {
        let (status, body) = list(&party, profile, token, headers).await;
        if status != StatusCode::OK
            || !projected(&body, &site, "north")
            || !fixture
                .audit_capture
                .entries()
                .last()
                .is_some_and(|entry| entry["record"]["basis"] == *basis)
        {
            unexpected.push((*basis, "held", status, body["code"].clone()));
        }
        // The same person holds both mandates, but chose only the northern organization.
        let (status, body) = list(&other, profile, token, headers).await;
        if status != StatusCode::OK || body["items"] != json!([]) {
            unexpected.push((*basis, "concealed", status, body["code"].clone()));
        }
    }
    let (status, body) = list(&other, "member", &member, &[]).await;
    if status != StatusCode::OK || !projected(&body, &other_site, "south") {
        unexpected.push(("headerless", "member", status, body["code"].clone()));
    }
    let (status, body) = list(&party, "service-member", &service, &[]).await;
    if status != StatusCode::BAD_REQUEST || body["code"] != "request.acting-for-statement-required"
    {
        unexpected.push(("headerless", "service", status, body["code"].clone()));
    }

    revoke_stated_membership(&fixture, &membership, &etag).await;
    for (basis, profile, token, headers) in &cases {
        let (status, body) = list(&party, profile, token, headers).await;
        if status != StatusCode::FORBIDDEN
            || body["code"] != "acting-for.not-held"
            || body.get("items").is_some()
        {
            unexpected.push((*basis, "revoked", status, body["code"].clone()));
        }
    }
    let (status, body) = list(&party, "member", &member, &[]).await;
    if status != StatusCode::OK || body["items"] != json!([]) {
        unexpected.push(("headerless", "revoked", status, body["code"].clone()));
    }
    fixture.database.cleanup().await;
    assert!(
        unexpected.is_empty(),
        "unexpected path responses: {unexpected:?}"
    );
}

async fn stated_record_body(response: axum::response::Response, party: &str) -> Value {
    let mut echoes = response.headers().get_all("registry-acting-for").iter();
    if response.status().is_success() {
        assert!(echoes.next().is_some_and(|value| value == party));
    }
    assert!(echoes.next().is_none());
    assert!(!response.headers().contains_key("registry-acting-for-actor"));
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn stated_record_create_and_get_check_the_actor_and_audit_the_service() {
    use registry_breg::audit::principal_pseudonym;
    use tower::ServiceExt as _;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    const RUN: &str = "clinic-run";
    let fixture = ActingForFixture::create_with(stated_record_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let party = fixture.create_org(&steward, "Org", "org").await;
    let (membership, etag) = fixture
        .create_membership(&steward, &party, ACTOR, true, None, None, "mem-actor")
        .await;
    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    let member = hasher
        .audit_reference_hash("breg-record-v1", scope, &membership)
        .unwrap();

    let exchange = async |id: Option<&str>, attempt: u32, status: StatusCode| {
        let (request, body, operation, step) = match id {
            None => (
                Request::post("/v1/records/facilities?accessProfile=service-member")
                    .header("content-type", "application/json")
                    .header("idempotency-key", format!("clinic-create-{attempt}")),
                Body::from(json!({"data": PartyCreate::data(&party)}).to_string()),
                "records.facility.create",
                "register",
            ),
            Some(id) => (
                Request::get(format!(
                    "/v1/records/facilities/{id}?accessProfile=service-member"
                )),
                Body::empty(),
                "records.facility.get",
                "observe",
            ),
        };
        let request = request
            .header("authorization", format!("Bearer {service}"))
            .header("registry-acting-for", &party)
            .header("registry-acting-for-actor", ACTOR)
            .header("registry-run-id", RUN)
            .header("registry-run-step", step)
            .header("registry-run-attempt", attempt.to_string())
            .body(body)
            .unwrap();
        let before = fixture.audit_capture.entries().len();
        let response = fixture.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status, "{operation}");
        let body = stated_record_body(response, &party).await;
        let entries = fixture.audit_capture.entries().split_off(before);
        assert_eq!(entries.len(), 2, "{operation}");
        assert!(entries[0]["record"]["phase"] == "attempt");
        let terminal = &entries[1]["record"];
        let private = [
            SERVICE,
            "test-service-client",
            &service,
            ACTOR,
            RUN,
            &party,
            &membership,
            "Clinic",
            "clinic-create-",
        ];
        if status == StatusCode::FORBIDDEN {
            assert!(body["code"] == "acting-for.not-held");
            assert!(assert_json_absent_strings(&body, private.into_iter().chain(id)).is_ok());
            assert!(terminal["phase"] == "refusal" || terminal["outcome"] == "refused");
        } else {
            assert!(body["data"]["domainData"]["organization"] == party);
            assert!(body["data"]["domainData"]["label"] == "Clinic");
            assert!(terminal["phase"] == "terminal");
            if let Some(id) = id {
                assert!(body["data"]["recordId"] == id);
                assert!(terminal["outcome"] == "returned");
            } else {
                assert!(terminal["outcome"] == "committed");
                assert!(
                    terminal["memberships"]
                        == json!([{
                            "recordType": "membership", "recordRevision": 1, "recordReference": member,
                        }])
                );
            }
        }
        let record_id = id.or_else(|| body["data"]["recordId"].as_str());
        for entry in &entries {
            assert!(
                assert_json_absent_strings(entry, private.into_iter().chain(record_id)).is_ok()
            );
            let record = &entry["record"];
            assert!(record["operationId"] == operation);
            assert!(record["principalReference"] == principal);
            assert!(record["sourceLabel"] == "directory");
            assert_stated_audit(record, scope, &party, ACTOR, Some((RUN, step, attempt)));
        }
        body
    };

    let created = exchange(None, 1, StatusCode::CREATED).await;
    let id = Some(created["data"]["recordId"].as_str().unwrap());
    exchange(id, 1, StatusCode::OK).await;

    // The service's own mandate cannot replace the revoked actor's mandate.
    fixture
        .create_membership(&steward, &party, SERVICE, true, None, None, "mem-service")
        .await;
    revoke_stated_membership(&fixture, &membership, &etag).await;
    exchange(id, 2, StatusCode::FORBIDDEN).await;
    exchange(None, 2, StatusCode::FORBIDDEN).await;
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn stated_create_checks_reference_only_partners_without_granting_a_read() {
    check_reference_only_partners(Operation::Create).await;
}

#[tokio::test]
async fn stated_patch_checks_reference_only_partners_without_granting_a_read() {
    check_reference_only_partners(Operation::Patch).await;
}

#[tokio::test]
async fn stated_batch_checks_reference_only_partners_atomically_without_granting_a_read() {
    check_reference_only_partners(Operation::Batch).await;
}

fn reference_only_partner_project() -> Value {
    let mut project = stated_record_project();
    // Keep the facility's party fixed while varying only the referenced partner.
    project["recordTypes"]["facility"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "partner", "type": "reference", "target": "organization",
            "classification": "internal"
        }));
    for grant in project["accessProfiles"]["service-member"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
    {
        if grant["recordType"] == "organization" {
            grant["operations"] = json!(["reference"]);
            grant["readableFields"] = json!([]);
        } else if grant["recordType"] == "facility" {
            for fields in ["readableFields", "writableFields"] {
                grant[fields].as_array_mut().unwrap().push(json!("partner"));
            }
        }
    }
    project
}

fn assert_partner_record<'a>(record: &'a Value, party: &str, label: &str) -> &'a str {
    let data = &record["domainData"];
    assert!(data["organization"] == party && data["partner"] == party);
    assert!(data["label"] == label);
    record["recordId"].as_str().unwrap()
}

async fn committed_facility_ids(fixture: &ActingForFixture) -> Vec<String> {
    fixture
        .database
        .admin
        .query(
            "SELECT record_id::text FROM registry_internal.registry_revision_commit_members
              WHERE entity_id = 'facility'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect()
}

async fn check_reference_only_partners(write_operation: Operation) {
    use registry_breg::audit::principal_pseudonym;
    use tower::ServiceExt as _;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    const RUN: &str = "clinic-run";
    let compiled = ActingForFixture::compile(&reference_only_partner_project());
    let table = &compiled.entities()["facility"].physical_table;
    let fixture = ActingForFixture::create_compiled(Arc::clone(&compiled), None).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let party = fixture.create_org(&steward, "Party name", "org").await;
    let other = fixture
        .create_org(&steward, "Other name", "other-org")
        .await;
    let missing = Uuid::new_v4().to_string();
    let (membership, _) = fixture
        .create_membership(&steward, &party, ACTOR, true, None, None, "mem-actor")
        .await;
    // The actor holds both mandates, but the statement names only the first.
    let (other_membership, _) = fixture
        .create_membership(&steward, &other, ACTOR, true, None, None, "mem-other")
        .await;

    let stated = |request: axum::http::request::Builder| {
        request
            .header("authorization", format!("Bearer {service}"))
            .header("registry-acting-for", &party)
            .header("registry-acting-for-actor", ACTOR)
    };
    let create = || {
        Request::post("/v1/records/facilities?accessProfile=service-member")
            .header("content-type", "application/json")
    };
    let (facility, operation, step, expected) = if write_operation == Operation::Patch {
        // The ETag binds the service's profile and projection. Seed without a partner.
        let seed = stated(create())
            .header("idempotency-key", "clinic-create-seed")
            .body(Body::from(
                json!({"data": PartyCreate::data(&party)}).to_string(),
            ))
            .unwrap();
        let response = fixture.app.clone().oneshot(seed).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let etag = etag_of(response.headers());
        let body = stated_record_body(response, &party).await;
        let id = body["data"]["recordId"].as_str().unwrap().to_owned();
        (Some((id, etag)), "patch", "patch", StatusCode::OK)
    } else if write_operation == Operation::Batch {
        (None, "batch", "register", StatusCode::OK)
    } else {
        (None, "create", "register", StatusCode::CREATED)
    };
    let key_prefix = format!("clinic-{operation}-");
    let write = async |partner: &str, attempt: u32| {
        let data = |label: &str, target: &str| json!({"organization": party, "label": label, "partner": target});
        let (request, body) = if let Some((id, etag)) = &facility {
            (
                Request::patch(format!(
                    "/v1/records/facilities/{id}?accessProfile=service-member"
                ))
                .header("if-match", etag)
                .header("content-type", "application/json-patch+json"),
                json!([{"op": "add", "path": "/data/partner", "value": partner}]),
            )
        } else if write_operation == Operation::Batch {
            // Only the second item's partner varies across the three attempts.
            (
                Request::post("/v1/records/facilities:batch?accessProfile=service-member")
                    .header("content-type", "application/json"),
                json!({"items": [
                    {"operation": "create", "data": data("Annex", &party)},
                    {"operation": "create", "data": data("Clinic", partner)}
                ]}),
            )
        } else {
            (create(), json!({"data": data("Clinic", partner)}))
        };
        let request = stated(request)
            .header("idempotency-key", format!("{key_prefix}{attempt}"))
            .header("registry-run-id", RUN)
            .header("registry-run-step", step)
            .header("registry-run-attempt", attempt.to_string())
            .body(Body::from(body.to_string()))
            .unwrap();
        let before = fixture.audit_capture.entries().len();
        let response = fixture.app.clone().oneshot(request).await.unwrap();
        (response, fixture.audit_capture.entries().split_off(before))
    };
    let state = async || {
        fixture.database.admin.query_one(
            &format!(
                "SELECT jsonb_build_array(
                   (SELECT jsonb_agg(f) FROM registry_data.\"{table}\" f),
                   (SELECT count(*) FROM registry_internal.registry_revisions),
                   (SELECT count(*) FROM registry_internal.registry_revision_commits),
                   (SELECT count(*) FROM registry_internal.registry_revision_commit_members),
                   (SELECT count(*) FROM registry_internal.registry_outbox),
                   (SELECT count(*) FROM registry_internal.registry_idempotency),
                   (SELECT count(*) FROM registry_internal.registry_generated_identifier_reservations),
                   (SELECT sum(next_value) FROM registry_internal.registry_generated_identifier_counters))"
            ),
            &[],
        ).await.unwrap().get::<_, Value>(0)
    };
    // Both refusals must leave the unique labels or the original ETag available.
    let before = state().await;
    let (hidden, hidden_audit) = write(&other, 1).await;
    let after_hidden = state().await;
    let (absent, absent_audit) = write(&missing, 2).await;
    let after_absent = state().await;
    let (written, commit) = write(&party, 3).await;
    let writes = committed_facility_ids(&fixture).await;
    let get = stated(Request::get(format!(
        "/v1/records/organizations/{party}?accessProfile=service-member"
    )))
    .body(Body::empty())
    .unwrap();
    let denied = fixture.app.clone().oneshot(get).await.unwrap();
    fixture.database.cleanup().await;

    assert!(
        before == after_hidden && before == after_absent,
        "refused references leave no partial writes"
    );
    let private = [
        SERVICE,
        "test-service-client",
        &service,
        ACTOR,
        RUN,
        &key_prefix,
        &membership,
        &other_membership,
        &other,
        &missing,
        "Party name",
        "Other name",
    ];
    assert_eq!(written.status(), expected);
    let body = stated_record_body(written, &party).await;
    assert!(assert_json_absent_strings(&body, private).is_ok());
    let mut sensitive = vec![party.as_str(), "Clinic"];
    if write_operation == Operation::Batch {
        let results = body["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|item| item["operation"] == "create"));
        let first = assert_partner_record(&results[0]["record"], &party, "Annex");
        let second = assert_partner_record(&results[1]["record"], &party, "Clinic");
        assert!(first != second);
        assert_eq!(writes.len(), 2);
        for id in [first, second] {
            assert!(writes.iter().any(|row| row == id));
        }
        sensitive.extend(["Annex", first, second, body["snapshot"].as_str().unwrap()]);
        sensitive.extend(results.iter().map(|item| item["etag"].as_str().unwrap()));
    } else {
        let id = assert_partner_record(&body["data"], &party, "Clinic");
        sensitive.push(id);
        if let Some((target, etag)) = &facility {
            assert!(id == target && body["data"]["revisionId"] == "2");
            sensitive.push(etag);
        }
    }
    let protected = || private.into_iter().chain(sensitive.iter().copied());
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let problem = stated_record_body(denied, &party).await;
    assert!(problem["code"] == "profile.not-authorized");
    assert!(assert_json_absent_strings(&problem, protected()).is_ok());

    let conflict = async |response: axum::response::Response| {
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let mut headers = response.headers().clone();
        assert!(!headers.contains_key("etag") && !headers.contains_key("location"));
        for name in ["traceparent", "x-request-id", "date"] {
            headers.remove(name);
        }
        let mut problem = stated_record_body(response, &party).await;
        assert!(problem["code"] == "mutation.conflict");
        assert!(problem.get("fieldPath").is_none());
        assert!(problem.get("results").is_none() && problem.get("snapshot").is_none());
        assert!(assert_json_absent_strings(&problem, protected()).is_ok());
        problem.as_object_mut().unwrap().remove("traceId").unwrap();
        (headers, problem)
    };
    assert!(conflict(hidden).await == conflict(absent).await);

    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    let member = hasher
        .audit_reference_hash("breg-record-v1", scope, &membership)
        .unwrap();
    for (entries, attempt, phase) in [
        (hidden_audit, 1, "refusal"),
        (absent_audit, 2, "refusal"),
        (commit, 3, "terminal"),
    ] {
        assert_eq!(entries.len(), 2, "the reference probe adds no linked read");
        assert!(entries[0]["record"]["phase"] == "attempt");
        let terminal = &entries[1]["record"];
        assert!(terminal["phase"] == phase);
        if phase == "terminal" {
            assert!(terminal["outcome"] == "committed");
            assert!(
                terminal["memberships"]
                    == json!([{
                        "recordType": "membership", "recordRevision": 1, "recordReference": member,
                    }])
            );
        }
        for entry in &entries {
            assert!(assert_json_absent_strings(entry, protected()).is_ok());
            let record = &entry["record"];
            assert!(record["operationId"] == format!("records.facility.{operation}"));
            assert!(record["principalReference"] == principal);
            assert!(record["sourceLabel"] == "directory");
            assert_stated_audit(record, scope, &party, ACTOR, Some((RUN, step, attempt)));
        }
    }
}

#[tokio::test]
async fn stated_batch_replay_requires_the_same_actor_and_a_current_mandate() {
    use registry_breg::audit::principal_pseudonym;
    use tower::ServiceExt as _;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    const OTHER: &str = "actor-b";
    const RUN: &str = "clinic-run";
    const KEY: &str = "clinic-batch";
    let fixture = ActingForFixture::create_with(stated_record_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let party = fixture.create_org(&steward, "Org", "org").await;
    let (membership, etag) = fixture
        .create_membership(&steward, &party, ACTOR, true, None, None, "mem-actor")
        .await;
    fixture
        .create_membership(&steward, &party, OTHER, true, None, None, "mem-other")
        .await;

    let batch = async |actor: &str, attempt: u32| {
        let body = json!({"items": [{"operation": "create", "data": PartyCreate::data(&party)}]});
        let request = Request::post("/v1/records/facilities:batch?accessProfile=service-member")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {service}"))
            .header("idempotency-key", KEY)
            .header("registry-acting-for", &party)
            .header("registry-acting-for-actor", actor)
            .header("registry-run-id", RUN)
            .header("registry-run-step", "register")
            .header("registry-run-attempt", attempt.to_string())
            .body(Body::from(body.to_string()))
            .unwrap();
        let before = fixture.audit_capture.entries().len();
        let response = fixture.app.clone().oneshot(request).await.unwrap();
        (response, fixture.audit_capture.entries().split_off(before))
    };
    let (created, commit) = batch(ACTOR, 1).await;
    let (replayed, replay) = batch(ACTOR, 2).await;
    let (conflict, reuse) = batch(OTHER, 2).await;

    // The service's own membership must not release the stored receipt.
    fixture
        .create_membership(&steward, &party, SERVICE, true, None, None, "mem-service")
        .await;
    revoke_stated_membership(&fixture, &membership, &etag).await;
    let (revoked, refusal) = batch(ACTOR, 3).await;
    let writes = committed_facility_ids(&fixture).await;
    fixture.database.cleanup().await;

    assert_eq!(created.status(), StatusCode::OK);
    assert_eq!(replayed.status(), StatusCode::OK);
    let receipt = stated_record_body(created, &party).await;
    assert!(stated_record_body(replayed, &party).await == receipt);
    assert_eq!(receipt["results"].as_array().unwrap().len(), 1);
    let item = &receipt["results"][0];
    assert!(item["operation"] == "create");
    assert!(item["record"]["domainData"]["organization"] == party);
    assert!(item["record"]["domainData"]["label"] == "Clinic");
    let id = item["record"]["recordId"].as_str().unwrap();
    assert_eq!(writes.len(), 1);
    assert!(writes[0] == id);

    let private = [
        SERVICE,
        "test-service-client",
        &service,
        ACTOR,
        OTHER,
        RUN,
        KEY,
        &membership,
    ];
    assert!(assert_json_absent_strings(&receipt, private).is_ok());
    let protected = || {
        private.into_iter().chain([
            party.as_str(),
            id,
            "Clinic",
            item["etag"].as_str().unwrap(),
            receipt["snapshot"].as_str().unwrap(),
        ])
    };
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(revoked.status(), StatusCode::FORBIDDEN);
    for (response, code) in [
        (conflict, "idempotency.key-reused"),
        (revoked, "acting-for.not-held"),
    ] {
        assert!(!response.headers().contains_key("etag"));
        assert!(!response.headers().contains_key("location"));
        let problem = stated_record_body(response, &party).await;
        assert!(problem["code"] == code);
        assert!(problem.get("results").is_none());
        assert!(assert_json_absent_strings(&problem, protected()).is_ok());
    }

    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    for (entries, actor, attempt, outcome) in [
        (commit, ACTOR, 1, Some("committed")),
        (replay, ACTOR, 2, Some("replayed")),
        (reuse, OTHER, 2, None),
        (refusal, ACTOR, 3, None),
    ] {
        assert_eq!(entries.len(), 2);
        assert!(entries[0]["record"]["phase"] == "attempt");
        for entry in &entries {
            assert!(assert_json_absent_strings(entry, protected()).is_ok());
        }
        let terminal = &entries[1]["record"];
        if let Some(outcome) = outcome {
            assert!(terminal["phase"] == "terminal" && terminal["outcome"] == outcome);
        } else {
            assert!(terminal["phase"] == "refusal");
        }
        assert!(terminal["operationId"] == "records.facility.batch");
        assert!(terminal["principalReference"] == principal);
        assert!(terminal["sourceLabel"] == "directory");
        assert_stated_audit(
            terminal,
            scope,
            &party,
            actor,
            Some((RUN, "register", attempt)),
        );
    }
}

async fn seed_stated_facility(
    fixture: &ActingForFixture,
    steward: &str,
    actor: &str,
) -> (String, String, (String, String)) {
    let party = fixture.create_org(steward, "Org", "org").await;
    let membership = fixture
        .create_membership(steward, &party, actor, true, None, None, "mem-actor")
        .await;
    let (id, _) = super::create(
        &fixture.app,
        "facilities",
        PartyCreate::data(&party),
        "clinic",
        steward,
    )
    .await;
    (party, id, membership)
}

async fn seed_other_stated_facility(
    fixture: &ActingForFixture,
    steward: &str,
    actor: &str,
) -> (String, String) {
    // The actor also holds the other mandate. Only the named party may be read.
    let other = fixture.create_org(steward, "Other", "other-org").await;
    fixture
        .create_membership(steward, &other, actor, true, None, None, "mem-other")
        .await;
    let (hidden, _) = super::create(
        &fixture.app,
        "facilities",
        json!({"organization": other, "label": "Other clinic"}),
        "other-clinic",
        steward,
    )
    .await;
    (other, hidden)
}

#[tokio::test]
async fn stated_actor_narrows_and_never_widens() {
    use tower::ServiceExt as _;

    const ACTOR: &str = "actor-a";
    let mut project = stated_record_project();
    let grant = &mut project["accessProfiles"]["service-member"]["permissions"]["records"][0];
    grant["operations"] = json!(["get"]);
    grant["readableFields"] = json!(["label"]);
    for key in ["writableFields", "revisionAccess", "provenanceFields"] {
        grant.as_object_mut().unwrap().remove(key);
    }
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token("svc-holder", "membership:service");
    let (party, id, _) = seed_stated_facility(&fixture, &steward, ACTOR).await;
    let (other, hidden) = seed_other_stated_facility(&fixture, &steward, ACTOR).await;

    let (status, _, stored) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{id}?accessProfile=steward"),
            &steward,
            &[],
            None,
        )
        .await;
    let get = async |uri: &str, party: &str| {
        let request = Request::get(uri)
            .header("authorization", format!("Bearer {service}"))
            .header("registry-acting-for", party)
            .header("registry-acting-for-actor", ACTOR)
            .header("registry-run-id", "clinic-run")
            .header("registry-run-step", "observe")
            .header("registry-run-attempt", "1")
            .body(Body::empty())
            .unwrap();
        fixture.app.clone().oneshot(request).await.unwrap()
    };
    let record = format!("/v1/records/facilities/{id}?accessProfile=service-member");
    let second = format!("/v1/records/facilities/{hidden}?accessProfile=service-member");
    let visible = get(&record, &party).await;
    let concealed = get(&second, &party).await;
    let control = get(&second, &other).await;
    let select = get(&format!("{record}&$select=label,organization"), &party).await;
    let list = get(
        "/v1/records/facilities?accessProfile=service-member",
        &party,
    )
    .await;
    fixture.database.cleanup().await;

    assert_eq!(status, StatusCode::OK);
    assert!(stored["data"]["domainData"]["organization"] == party);
    for (response, party, id, label) in [
        (visible, &party, &id, "Clinic"),
        (control, &other, &hidden, "Other clinic"),
    ] {
        assert_eq!(response.status(), StatusCode::OK);
        let body = stated_record_body(response, party).await;
        assert!(body["data"]["recordId"] == *id);
        assert!(body["data"]["domainData"] == json!({"label": label}));
    }
    for (response, status, code) in [
        (concealed, StatusCode::NOT_FOUND, "resource.not-found"),
        (select, StatusCode::FORBIDDEN, "profile.not-authorized"),
        (list, StatusCode::FORBIDDEN, "profile.not-authorized"),
    ] {
        assert_eq!(response.status(), status);
        let problem = stated_record_body(response, &party).await;
        assert!(problem["code"] == code);
        let private = [
            ACTOR,
            &service,
            &party,
            &other,
            &id,
            &hidden,
            "Clinic",
            "Other clinic",
        ];
        assert!(assert_json_absent_strings(&problem, private).is_ok());
    }
}

#[tokio::test]
async fn stated_batch_get_narrows_each_item_and_withholds_unaudited_refusal() {
    use registry_breg::audit::{principal_pseudonym, AUDIT_SCHEMA};
    use tower::ServiceExt as _;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    const RUN: &str = "clinic-run";
    let fixture = ActingForFixture::create_with(stated_record_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let (party, id, (membership, etag)) = seed_stated_facility(&fixture, &steward, ACTOR).await;
    let (other, hidden) = seed_other_stated_facility(&fixture, &steward, ACTOR).await;
    let read = async |attempt: u32| {
        let request = Request::post("/v1/records/facilities:get?accessProfile=service-member")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {service}"))
            .header("registry-acting-for", &party)
            .header("registry-acting-for-actor", ACTOR)
            .header("registry-run-id", RUN)
            .header("registry-run-step", "observe")
            .header("registry-run-attempt", attempt.to_string())
            .body(Body::from(json!({"ids": [id, hidden]}).to_string()))
            .unwrap();
        fixture.app.clone().oneshot(request).await.unwrap()
    };
    let before = fixture.audit_capture.entries().len();
    let held = read(1).await;
    let entries = fixture.audit_capture.entries().split_off(before);

    fixture
        .create_membership(&steward, &party, SERVICE, true, None, None, "mem-service")
        .await;
    revoke_stated_membership(&fixture, &membership, &etag).await;
    let before = fixture.audit_capture.entries().len();
    let revoked = read(2).await;
    let refusal = fixture.audit_capture.entries().split_off(before);
    fixture.audit_capture.fail_on(AUDIT_SCHEMA, "terminal");
    let failed = read(3).await;
    fixture.database.cleanup().await;

    let private = [
        SERVICE,
        "test-service-client",
        &service,
        ACTOR,
        RUN,
        &membership,
        &other,
        "Other clinic",
    ];
    let protected = || {
        private
            .into_iter()
            .chain([party.as_str(), &id, &hidden, "Clinic"])
    };
    assert_eq!(held.status(), StatusCode::OK);
    let body = stated_record_body(held, &party).await;
    assert!(assert_json_absent_strings(&body, private).is_ok());
    let items = body["items"].as_array().expect("batch items");
    assert_eq!(items.len(), 2);
    assert!(items[0]["id"] == id);
    assert!(items[0].get("problem").is_none());
    let visible = &items[0]["record"]["data"];
    assert!(visible["recordId"] == id);
    assert!(visible["domainData"]["organization"] == party);
    assert!(visible["domainData"]["label"] == "Clinic");
    assert!(items[1] == json!({"id": hidden, "problem": {"code": "resource.not-found"}}));

    assert_eq!(revoked.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.audit_capture.matched_refusal_count(), 1);
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    for (response, code) in [
        (revoked, "acting-for.not-held"),
        (failed, "source.unavailable"),
    ] {
        let problem = stated_record_body(response, &party).await;
        assert!(problem["code"] == code);
        assert!(problem.get("items").is_none());
        assert!(assert_json_absent_strings(&problem, protected()).is_ok());
    }

    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(refusal.len(), 2);
    for (pair, target, outcome, attempt) in [
        (&entries[..2], &id, "returned", 1),
        (&entries[2..], &hidden, "empty", 1),
        (&refusal[..], &id, "refused", 2),
    ] {
        for entry in pair {
            assert!(assert_json_absent_strings(entry, protected()).is_ok());
        }
        assert!(pair[0]["record"]["phase"] == "attempt");
        let terminal = &pair[1]["record"];
        assert!(terminal["phase"] == "terminal");
        assert!(terminal["outcome"] == outcome);
        assert!(terminal["operationId"] == "records.facility.get");
        assert!(terminal["principalReference"] == principal);
        assert!(terminal["sourceLabel"] == "directory");
        let reference = hasher
            .audit_reference_hash("breg-record-v1", scope, target)
            .unwrap();
        assert!(terminal["recordReference"] == reference);
        assert_stated_audit(
            terminal,
            scope,
            &party,
            ACTOR,
            Some((RUN, "observe", attempt)),
        );
    }
}

#[tokio::test]
async fn stated_lookup_narrows_to_the_named_party_and_withholds_unaudited_refusal() {
    use registry_breg::audit::{principal_pseudonym, AUDIT_SCHEMA};
    use tower::ServiceExt as _;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    const RUN: &str = "clinic-run";
    let mut project = stated_record_project();
    let facility = &mut project["accessProfiles"]["service-member"]["permissions"]["records"][0];
    facility["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("lookup"));
    facility["lookups"] = json!([{"selector": "label", "valueOrigin": "request"}]);
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let (party, id, (membership, etag)) = seed_stated_facility(&fixture, &steward, ACTOR).await;
    let (other, hidden) = seed_other_stated_facility(&fixture, &steward, ACTOR).await;
    let lookup = async |label: &str, attempt: u32| {
        let body = json!({"selector": "label", "values": {"label": label}});
        let request = Request::post("/v1/records/facilities:lookup?accessProfile=service-member")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {service}"))
            .header("registry-acting-for", &party)
            .header("registry-acting-for-actor", ACTOR)
            .header("registry-run-id", RUN)
            .header("registry-run-step", "lookup")
            .header("registry-run-attempt", attempt.to_string())
            .body(Body::from(body.to_string()))
            .unwrap();
        let before = fixture.audit_capture.entries().len();
        let response = fixture.app.clone().oneshot(request).await.unwrap();
        (response, fixture.audit_capture.entries().split_off(before))
    };
    let (held, returned) = lookup("Clinic", 1).await;
    let (concealed, concealed_audit) = lookup("Other clinic", 2).await;
    let (absent, absent_audit) = lookup("Missing clinic", 3).await;

    let (service_membership, _) = fixture
        .create_membership(&steward, &party, SERVICE, true, None, None, "mem-service")
        .await;
    revoke_stated_membership(&fixture, &membership, &etag).await;
    let (revoked, refusal) = lookup("Clinic", 4).await;
    fixture.audit_capture.fail_on(AUDIT_SCHEMA, "terminal");
    let (failed, failed_audit) = lookup("Clinic", 5).await;
    fixture.database.cleanup().await;

    let private = [
        SERVICE,
        "test-service-client",
        &service,
        ACTOR,
        RUN,
        &membership,
        &service_membership,
        &other,
        &hidden,
        "Other clinic",
        "Missing clinic",
    ];
    let protected = || private.into_iter().chain([party.as_str(), &id, "Clinic"]);
    assert_eq!(held.status(), StatusCode::OK);
    let body = stated_record_body(held, &party).await;
    assert!(assert_json_absent_strings(&body, private).is_ok());
    assert!(body["data"]["recordId"] == id);
    assert!(body["data"]["domainData"]["organization"] == party);
    assert!(body["data"]["domainData"]["label"] == "Clinic");

    let unresolved = async |response: axum::response::Response| {
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let mut problem = stated_record_body(response, &party).await;
        assert!(problem["code"] == "lookup.unresolved");
        assert!(assert_json_absent_strings(&problem, protected()).is_ok());
        problem.as_object_mut().unwrap().remove("traceId").unwrap();
        problem
    };
    assert!(unresolved(concealed).await == unresolved(absent).await);
    assert_eq!(revoked.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.audit_capture.matched_refusal_count(), 1);
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    for (response, code) in [
        (revoked, "acting-for.not-held"),
        (failed, "source.unavailable"),
    ] {
        let problem = stated_record_body(response, &party).await;
        assert!(problem["code"] == code);
        assert!(problem.get("data").is_none());
        assert!(assert_json_absent_strings(&problem, protected()).is_ok());
    }

    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    for (entries, outcome, attempt) in [
        (returned, Some("returned"), 1),
        (concealed_audit, Some("unresolved"), 2),
        (absent_audit, Some("unresolved"), 3),
        (refusal, Some("refused"), 4),
        (failed_audit, None, 5),
    ] {
        assert_eq!(entries.len(), if outcome.is_some() { 2 } else { 1 });
        assert!(entries[0]["record"]["phase"] == "attempt");
        if let Some(outcome) = outcome {
            let terminal = &entries[1]["record"];
            assert!(terminal["phase"] == "terminal");
            assert!(terminal["outcome"] == outcome);
            if outcome == "unresolved" {
                assert!(terminal.get("resultCount").is_none());
                assert!(terminal.get("recordReference").is_none());
            }
        }
        for entry in &entries {
            assert!(assert_json_absent_strings(entry, protected()).is_ok());
            let record = &entry["record"];
            assert!(record["operationId"] == "records.facility.lookup");
            assert!(record["principalReference"] == principal);
            assert!(record["sourceLabel"] == "directory");
            assert_stated_audit(record, scope, &party, ACTOR, Some((RUN, "lookup", attempt)));
        }
    }
}

#[tokio::test]
async fn stated_list_narrows_to_the_named_party_and_withholds_unaudited_refusal() {
    assert_stated_facility_collection(
        "/v1/records/facilities?accessProfile=service-member",
        "records.facility.list",
    )
    .await;
}

#[tokio::test]
async fn stated_snapshot_narrows_to_the_named_party_and_withholds_unaudited_refusal() {
    assert_stated_facility_collection(
        "/v1/records/facilities:snapshot?accessProfile=service-member",
        "records.facility.snapshot",
    )
    .await;
}

async fn assert_stated_facility_collection(uri: &str, operation: &str) {
    use registry_breg::audit::{principal_pseudonym, AUDIT_SCHEMA};
    use tower::ServiceExt as _;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    const RUN: &str = "clinic-run";
    let fixture = ActingForFixture::create_with(stated_record_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let (party, id, (membership, etag)) = seed_stated_facility(&fixture, &steward, ACTOR).await;
    let (other, hidden) = seed_other_stated_facility(&fixture, &steward, ACTOR).await;
    let read = async |attempt: u32| {
        let request = Request::get(uri)
            .header("authorization", format!("Bearer {service}"))
            .header("registry-acting-for", &party)
            .header("registry-acting-for-actor", ACTOR)
            .header("registry-run-id", RUN)
            .header("registry-run-step", "observe")
            .header("registry-run-attempt", attempt.to_string())
            .body(Body::empty())
            .unwrap();
        fixture.app.clone().oneshot(request).await.unwrap()
    };
    let before = fixture.audit_capture.entries().len();
    let held = read(1).await;
    let entries = fixture.audit_capture.entries().split_off(before);

    fixture
        .create_membership(&steward, &party, SERVICE, true, None, None, "mem-service")
        .await;
    revoke_stated_membership(&fixture, &membership, &etag).await;
    let before = fixture.audit_capture.entries().len();
    let revoked = read(2).await;
    let refusal = fixture.audit_capture.entries().split_off(before);
    fixture.audit_capture.fail_on(AUDIT_SCHEMA, "terminal");
    let failed = read(3).await;
    fixture.database.cleanup().await;

    let private = [
        SERVICE,
        "test-service-client",
        &service,
        ACTOR,
        RUN,
        &membership,
        &other,
        &hidden,
        "Other clinic",
    ];
    let protected = || private.into_iter().chain([party.as_str(), &id, "Clinic"]);
    assert_eq!(held.status(), StatusCode::OK);
    let body = stated_record_body(held, &party).await;
    assert!(assert_json_absent_strings(&body, private).is_ok());
    let items = body["items"].as_array().expect("facility collection items");
    assert_eq!(items.len(), 1);
    assert!(body["pageInfo"]["nextCursor"].is_null());
    assert!(items[0]["recordId"] == id);
    assert!(items[0]["domainData"]["organization"] == party);
    assert!(items[0]["domainData"]["label"] == "Clinic");

    assert_eq!(revoked.status(), StatusCode::FORBIDDEN);
    assert_eq!(fixture.audit_capture.matched_refusal_count(), 1);
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    for (response, code) in [
        (revoked, "acting-for.not-held"),
        (failed, "source.unavailable"),
    ] {
        let problem = stated_record_body(response, &party).await;
        assert!(problem["code"] == code);
        assert!(problem.get("items").is_none());
        assert!(problem.get("snapshot").is_none());
        assert!(assert_json_absent_strings(&problem, protected()).is_ok());
    }

    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    for (pair, outcome, attempt) in [(&entries, "returned", 1), (&refusal, "refused", 2)] {
        assert_eq!(pair.len(), 2);
        assert!(pair[0]["record"]["phase"] == "attempt");
        assert!(pair[1]["record"]["phase"] == "terminal");
        assert!(pair[1]["record"]["outcome"] == outcome);
        for entry in pair {
            assert!(assert_json_absent_strings(entry, protected()).is_ok());
            let record = &entry["record"];
            assert!(record["operationId"] == operation);
            assert!(record["principalReference"] == principal);
            assert!(record["sourceLabel"] == "directory");
            assert_stated_audit(
                record,
                scope,
                &party,
                ACTOR,
                Some((RUN, "observe", attempt)),
            );
        }
    }
}

#[tokio::test]
async fn a_statement_with_no_run_header_is_served_and_audited_without_a_run_reference() {
    assert_stated_revision_read(StatusCode::OK).await;
}

#[tokio::test]
async fn not_held_under_a_statement_is_audited_as_service_stated() {
    assert_stated_revision_read(StatusCode::FORBIDDEN).await;
}

async fn assert_stated_revision_read(expected: StatusCode) {
    use registry_breg::audit::{principal_pseudonym, AUDIT_SCHEMA};
    use tower::ServiceExt as _;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    let fixture = ActingForFixture::create_with(stated_record_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let (party, id, (membership, etag)) = seed_stated_facility(&fixture, &steward, ACTOR).await;
    if expected == StatusCode::FORBIDDEN {
        // Only the service still holds a mandate for this party.
        fixture
            .create_membership(&steward, &party, SERVICE, true, None, None, "mem-service")
            .await;
        revoke_stated_membership(&fixture, &membership, &etag).await;
    }

    let uri = format!("/v1/records/facilities/{id}/revisions?accessProfile=service-member");
    let read = async || {
        let request = Request::get(&uri)
            .header("authorization", format!("Bearer {service}"))
            .header("registry-acting-for", &party)
            .header("registry-acting-for-actor", ACTOR)
            .body(Body::empty())
            .unwrap();
        fixture.app.clone().oneshot(request).await.unwrap()
    };
    let before = fixture.audit_capture.entries().len();
    let response = read().await;
    let entries = fixture.audit_capture.entries().split_off(before);
    let failed = if expected == StatusCode::FORBIDDEN {
        // A detached audit could still appear in the capture. A failed append
        // must withhold the refusal itself.
        fixture.audit_capture.fail_on(AUDIT_SCHEMA, "terminal");
        Some(read().await)
    } else {
        None
    };
    fixture.database.cleanup().await;

    assert_eq!(response.status(), expected);
    let body = stated_record_body(response, &party).await;
    assert_eq!(entries.len(), 2);
    assert!(entries[0]["record"]["phase"] == "attempt");
    let terminal = &entries[1]["record"];
    assert!(terminal["phase"] == "terminal");
    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    let private = [
        SERVICE,
        "test-service-client",
        &service,
        ACTOR,
        &party,
        &membership,
        &id,
        "Clinic",
    ];
    for entry in &entries {
        assert!(assert_json_absent_strings(entry, private).is_ok());
        let record = &entry["record"];
        assert!(record["operationId"] == "records.facility.revisions.list");
        assert!(record["principalReference"] == principal);
        assert!(record["sourceLabel"] == "directory");
        assert_stated_audit(record, scope, &party, ACTOR, None);
    }

    if let Some(unavailable) = failed {
        assert!(terminal["outcome"] == "refused");
        assert!(body["code"] == "acting-for.not-held");
        assert_eq!(fixture.audit_capture.matched_refusal_count(), 1);
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        let problem = stated_record_body(unavailable, &party).await;
        assert!(problem["code"] == "source.unavailable");
        for error in [&body, &problem] {
            assert!(error.get("items").is_none());
            assert!(assert_json_absent_strings(error, private).is_ok());
        }
    } else {
        assert!(terminal["outcome"] == "returned");
        let items = body["items"].as_array().expect("visible revisions");
        assert_eq!(items.len(), 1);
        assert!(items[0]["recordId"] == id);
        assert!(items[0]["revisionId"] == "1");
        assert!(items[0]["domainData"]["organization"] == party);
        assert!(items[0]["domainData"]["label"] == "Clinic");
    }
}

#[tokio::test]
async fn revocation_waits_for_an_in_flight_stated_write() {
    const ACTOR: &str = "actor-a";
    let compiled = ActingForFixture::compile(&stated_record_project());
    let fixture = ActingForFixture::create_compiled(Arc::clone(&compiled), None).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token("svc-holder", "membership:service");
    let party = fixture.create_org(&steward, "Org", "org").await;
    let (membership, etag) = fixture
        .create_membership(&steward, &party, ACTOR, true, None, None, "mem-actor")
        .await;
    let headers = [
        ("registry-acting-for", party.as_str()),
        ("registry-acting-for-actor", ACTOR),
        ("idempotency-key", "clinic-create"),
    ];
    let create = || {
        fixture.send(
            Method::POST,
            "/v1/records/facilities?accessProfile=service-member",
            &service,
            &headers,
            Some(json!({"data": PartyCreate::data(&party)})),
        )
    };

    // Stop the INSERT after the writer locks the actor's membership, before
    // either request can contend for the revision clock.
    let admin = &fixture.database.admin;
    let table = &compiled.entities()["facility"].physical_table;
    admin
        .batch_execute(&format!(
            "BEGIN; LOCK TABLE registry_data.\"{table}\" IN SHARE MODE"
        ))
        .await
        .unwrap();
    let wait_for_blocked_pid = async |kind: &str, blocker: Option<i32>| loop {
        if let Some(row) = admin
            .query_opt(
                "SELECT pid FROM pg_locks
                 WHERE NOT granted AND locktype = $1
                   AND COALESCE($2, pg_backend_pid()) = ANY(pg_blocking_pids(pid))",
                &[&kind, &blocker],
            )
            .await
            .unwrap()
        {
            return row.get::<_, i32>(0);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let revoke = async {
        let writer = wait_for_blocked_pid("relation", None).await;
        tokio::join!(
            revoke_stated_membership(&fixture, &membership, &etag),
            async {
                wait_for_blocked_pid("transactionid", Some(writer)).await;
                admin.batch_execute("ROLLBACK").await.unwrap();
            }
        );
    };
    let result = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(create(), revoke)
    })
    .await;
    let Ok(((created, _, _), ())) = result else {
        fixture.database.cleanup().await;
        panic!("expected the insert to wait on the table and revocation to wait on the writer");
    };
    let (replayed, _, problem) = create().await;
    fixture.database.cleanup().await;
    assert_eq!(created, StatusCode::CREATED);
    assert_eq!(replayed, StatusCode::FORBIDDEN);
    assert!(problem["code"] == "acting-for.not-held");
}

#[tokio::test]
async fn stated_access_log_requires_bearer_ownership_and_a_current_actor_mandate() {
    use registry_breg::audit::{principal_pseudonym, AUDIT_SCHEMA};
    use tower::ServiceExt as _;
    use tracing::instrument::WithSubscriber as _;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    const RUN: &str = "clinic-run";
    let mut project = service_member_project();
    project["recordTypes"]["facility"]["accessLog"] = json!({"subjectField": "label"});
    let profile = &mut project["accessProfiles"]["service-member"];
    profile["requesterClients"] = json!(["test-service-client"]);
    let grant = &mut profile["permissions"]["records"][0];
    grant["operations"] = json!(["get"]);
    grant["actingFor"] = json!({"sourceLabel": "directory"});
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let party = fixture.create_org(&steward, "Org", "org").await;
    let (membership, etag) = fixture
        .create_membership(&steward, &party, ACTOR, true, None, None, "mem-actor")
        .await;
    let read = async |id: &str, suffix: &str, attempt: u32| {
        let request = Request::get(format!(
            "/v1/records/facilities/{id}{suffix}?accessProfile=service-member"
        ))
        .header("authorization", format!("Bearer {service}"))
        .header("registry-acting-for", &party)
        .header("registry-acting-for-actor", ACTOR)
        .header("registry-run-id", RUN)
        .header("registry-run-step", "history")
        .header("registry-run-attempt", attempt.to_string())
        .body(Body::empty())
        .unwrap();
        fixture.app.clone().oneshot(request).await.unwrap()
    };

    // Each Record is visible under the same mandate and has a real read to disclose.
    let seed = async |subject: &str, key: &str| {
        let (id, _) = super::create(
            &fixture.app,
            "facilities",
            json!({"organization": party, "label": subject}),
            key,
            &steward,
        )
        .await;
        assert_eq!(read(&id, "", 1).await.status(), StatusCode::OK);
        id
    };
    let owned = seed(SERVICE, "service-record").await;
    let actor_record = seed(ACTOR, "actor-record").await;
    let party_record = seed(&party, "party-record").await;
    let held = read(&owned, "/access-log", 1).await;
    let actor_log = read(&actor_record, "/access-log", 1).await;
    let party_log = read(&party_record, "/access-log", 1).await;

    fixture
        .create_membership(&steward, &party, SERVICE, true, None, None, "mem-service")
        .await;
    revoke_stated_membership(&fixture, &membership, &etag).await;
    let before = fixture.audit_capture.entries().len();
    let revoked = read(&owned, "/access-log", 2).await;
    let refusal = fixture.audit_capture.entries().split_off(before);
    fixture.audit_capture.fail_on(AUDIT_SCHEMA, "terminal");
    let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
    let failed = read(&owned, "/access-log", 3)
        .with_subscriber(logs.subscriber())
        .await;
    fixture.database.cleanup().await;

    assert_eq!(held.status(), StatusCode::OK);
    let page = stated_record_body(held, &party).await;
    let events = page["events"].as_array().expect("access log events");
    assert_eq!(events.len(), 1);
    assert!(events[0]["operationId"] == "records.facility.get");
    let private = [
        SERVICE,
        ACTOR,
        RUN,
        "test-service-client",
        &service,
        &party,
        &membership,
        &owned,
        &actor_record,
        &party_record,
    ];
    for (response, status, code) in [
        (actor_log, StatusCode::NOT_FOUND, "resource.not-found"),
        (party_log, StatusCode::NOT_FOUND, "resource.not-found"),
        (revoked, StatusCode::FORBIDDEN, "acting-for.not-held"),
        (
            failed,
            StatusCode::SERVICE_UNAVAILABLE,
            "source.unavailable",
        ),
    ] {
        assert_eq!(response.status(), status);
        let problem = stated_record_body(response, &party).await;
        assert!(problem["code"] == code);
        assert!(problem.get("events").is_none());
        assert!(assert_json_absent_strings(&problem, private).is_ok());
    }

    assert_eq!(refusal.len(), 2);
    assert!(refusal[0]["record"]["phase"] == "attempt");
    assert!(refusal[0]["correlation"] == refusal[1]["correlation"]);
    let terminal = &refusal[1]["record"];
    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    assert!(terminal["phase"] == "terminal");
    assert!(terminal["outcome"] == "refused");
    assert!(terminal["operationId"] == "records.facility.get:access-log");
    assert!(terminal["principalReference"] == principal);
    assert!(terminal["sourceLabel"] == "directory");
    assert_stated_audit(terminal, scope, &party, ACTOR, Some((RUN, "history", 2)));
    assert!(assert_json_absent_strings(terminal, private).is_ok());
    assert_eq!(fixture.audit_capture.matched_refusal_count(), 1);
    let diagnostics = logs.text();
    assert!(diagnostics.contains("terminal audit entry was not recorded"));
    assert!(private.iter().all(|value| !diagnostics.contains(value)));
}

#[tokio::test]
async fn stated_record_attachment_withholds_not_held_until_audited() {
    use registry_breg::audit::{principal_pseudonym, AUDIT_SCHEMA};

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    let mut project = stated_record_project();
    project["recordTypes"]["facility"]["attachments"] = json!([{
        "id": "evidence", "maximumBytes": 64, "contentTypes": ["text/plain"],
        "classification": "restricted", "writeOnce": true
    }]);
    let facility = &mut project["accessProfiles"]["service-member"]["permissions"]["records"][0];
    facility["readableAttachments"] = json!(["evidence"]);
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let (party, id, (membership, etag)) = seed_stated_facility(&fixture, &steward, ACTOR).await;
    let uri =
        format!("/v1/records/facilities/{id}/attachments/evidence?accessProfile=service-member");
    let headers = [
        ("registry-acting-for", party.as_str()),
        ("registry-acting-for-actor", ACTOR),
        ("registry-run-id", "clinic-run"),
        ("registry-run-step", "download"),
        ("registry-run-attempt", "1"),
    ];
    let download = || fixture.send(Method::GET, &uri, &service, &headers, None);

    // The actor holds the mandate, but the readable slot is empty.
    let (status, _, problem) = download().await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(problem["code"], "resource.not-found");

    revoke_stated_membership(&fixture, &membership, &etag).await;
    let before = fixture.audit_capture.entries().len();
    let (status, _, problem) = download().await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], "acting-for.not-held");
    let entries = fixture.audit_capture.entries();
    let terminal = &entries[before..].last().expect("attachment refusal audit")["record"];
    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    assert_eq!(terminal["phase"], "terminal");
    assert_eq!(terminal["outcome"], "refused");
    assert_eq!(
        terminal["operationId"],
        "records.facility.get:attachment:evidence"
    );
    assert!(terminal["principalReference"] == principal);
    assert_eq!(terminal["sourceLabel"], "directory");
    assert_stated_audit(
        terminal,
        scope,
        &party,
        ACTOR,
        Some(("clinic-run", "download", 1)),
    );

    fixture.audit_capture.fail_on(AUDIT_SCHEMA, "terminal");
    let (status, _, problem) = download().await;
    assert_eq!(fixture.audit_capture.matched_refusal_count(), 1);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(problem["code"], "source.unavailable");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn stated_record_patch_and_tombstone_recheck_the_actor_mandate() {
    use registry_breg::audit::principal_pseudonym;
    use tower::ServiceExt as _;

    const SERVICE: &str = "svc-holder";
    const ACTOR: &str = "actor-a";
    const RUN: &str = "clinic-run";
    let fixture = ActingForFixture::create_with(stated_record_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token(SERVICE, "membership:service");
    let (party, id, (membership, membership_etag)) =
        seed_stated_facility(&fixture, &steward, ACTOR).await;
    let (live, _) = super::create(
        &fixture.app,
        "facilities",
        json!({"organization": party, "label": "Live clinic"}),
        "live-clinic",
        &steward,
    )
    .await;
    let scope = &fixture.expected.activation_id;
    let hasher = ActingForFixture::audit_profile().key_hasher();
    let principal = principal_pseudonym(&hasher, scope, SERVICE, None).unwrap();
    let reference = |value: &str| {
        hasher
            .audit_reference_hash("breg-record-v1", scope, value)
            .unwrap()
    };
    let memberships = json!([{
        "recordType": "membership", "recordRevision": 1, "recordReference": reference(&membership),
    }]);
    let private = [
        SERVICE,
        "test-service-client",
        &service,
        ACTOR,
        RUN,
        &membership,
    ];
    let hidden = [party.as_str(), &id, &live, "Clinic", "Live clinic"];

    for (target, attempt, label, expected) in [
        (&id, 1, "Renamed clinic", StatusCode::OK),
        (&live, 2, "Refused clinic", StatusCode::FORBIDDEN),
    ] {
        let uri = format!("/v1/records/facilities/{target}?accessProfile=service-member");
        let request = |method| {
            Request::builder()
                .method(method)
                .uri(&uri)
                .header("authorization", format!("Bearer {service}"))
                .header("registry-acting-for", &party)
                .header("registry-acting-for-actor", ACTOR)
        };
        // Read each live row as the service while the stated actor still holds the mandate.
        let response = fixture
            .app
            .clone()
            .oneshot(request(Method::GET).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut etag = etag_of(response.headers());
        let seed = stated_record_body(response, &party).await;
        assert!(seed["data"]["recordId"] == target.as_str());
        let number = seed["data"]["domainData"]["number"].as_str().unwrap();
        if expected == StatusCode::FORBIDDEN {
            fixture
                .create_membership(&steward, &party, SERVICE, true, None, None, "mem-service")
                .await;
            revoke_stated_membership(&fixture, &membership, &membership_etag).await;
        }

        let patch = json!([{"op": "replace", "path": "/data/label", "value": label}]);
        for (step, revision, builder, payload) in [
            (
                "patch",
                2,
                request(Method::PATCH).header("content-type", "application/json-patch+json"),
                Body::from(patch.to_string()),
            ),
            ("tombstone", 3, request(Method::DELETE), Body::empty()),
        ] {
            let key = format!("clinic-{step}-{attempt}");
            let write = builder
                .header("idempotency-key", &key)
                .header("if-match", &etag)
                .header("registry-run-id", RUN)
                .header("registry-run-step", step)
                .header("registry-run-attempt", attempt.to_string())
                .body(payload)
                .unwrap();
            let before = fixture.audit_capture.entries().len();
            let response = fixture.app.clone().oneshot(write).await.unwrap();
            assert_eq!(response.status(), expected, "{step}");
            let entries = fixture.audit_capture.entries().split_off(before);
            assert_eq!(entries.len(), 2);
            assert!(entries[0]["record"]["phase"] == "attempt");
            let terminal = &entries[1]["record"];
            let sensitive = || private.into_iter().chain([key.as_str(), etag.as_str()]);
            let protected = || sensitive().chain(hidden).chain([number, label]);
            for entry in &entries {
                assert!(assert_json_absent_strings(entry, protected()).is_ok());
                let record = &entry["record"];
                assert!(record["operationId"] == format!("records.facility.{step}"));
                assert!(record["principalReference"] == principal);
                assert!(record["recordReference"] == reference(target));
                assert!(record["sourceLabel"] == "directory");
                assert_stated_audit(record, scope, &party, ACTOR, Some((RUN, step, attempt)));
            }
            if expected == StatusCode::FORBIDDEN {
                assert!(terminal["phase"] == "refusal");
                assert!(!response.headers().contains_key("etag"));
                assert!(!response.headers().contains_key("location"));
                let problem = stated_record_body(response, &party).await;
                assert!(problem["code"] == "acting-for.not-held");
                assert!(problem.get("data").is_none());
                assert!(assert_json_absent_strings(&problem, protected()).is_ok());
            } else {
                assert!(terminal["phase"] == "terminal" && terminal["outcome"] == "committed");
                assert!(terminal["recordRevision"] == revision);
                assert!(terminal["memberships"] == memberships);
                let next = etag_of(response.headers());
                let body = stated_record_body(response, &party).await;
                assert!(assert_json_absent_strings(&body, sensitive()).is_ok());
                assert!(body["data"]["recordId"] == target.as_str());
                let revision_id = revision.to_string();
                assert!(body["data"]["revisionId"] == revision_id);
                assert!(body["data"]["domainData"]["organization"] == party);
                assert!(body["data"]["domainData"]["label"] == label);
                etag = next;
            }
        }
    }

    let (status, _, current) = fixture
        .send(
            Method::GET,
            &format!("/v1/records/facilities/{live}?accessProfile=steward"),
            &steward,
            &[],
            None,
        )
        .await;
    let revisions = fixture
        .database
        .admin
        .query(
            "SELECT record_id::text, record_revision, mutation_kind, record_lifecycle
               FROM registry_internal.registry_revisions
              WHERE entity_id = 'facility'
              ORDER BY (record_id::text = $1) DESC, record_revision",
            &[&id],
        )
        .await
        .unwrap();
    fixture.database.cleanup().await;
    assert_eq!(status, StatusCode::OK);
    assert!(current["data"]["revisionId"] == "1");
    assert!(current["data"]["domainData"]["label"] == "Live clinic");
    let expected = [
        (&id, 1, "create", "active"),
        (&id, 2, "patch", "active"),
        (&id, 3, "tombstone", "tombstoned"),
        (&live, 1, "create", "active"),
    ];
    assert_eq!(revisions.len(), expected.len());
    for (row, (target, revision, kind, lifecycle)) in revisions.iter().zip(expected) {
        assert!(row.get::<_, &str>(0) == target);
        assert_eq!(row.get::<_, i64>(1), revision);
        assert!(row.get::<_, &str>(2) == kind);
        assert!(row.get::<_, &str>(3) == lifecycle);
    }
}

#[tokio::test]
async fn statement_record_mutations_require_both_headers() {
    let compiled = ActingForFixture::compile(&stated_record_project());
    let fixture = ActingForFixture::create_compiled(Arc::clone(&compiled), None).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let service = fixture.service_token("svc-holder", "membership:service");
    let party = fixture.create_org(&steward, "Org", "org").await;
    // An own-right membership must not substitute for a statement.
    fixture
        .create_membership(&steward, &party, "svc-holder", true, None, None, "mem")
        .await;
    let (status, _, created) = fixture
        .send(
            Method::POST,
            "/v1/records/facilities?accessProfile=steward",
            &steward,
            &[("idempotency-key", "seed")],
            Some(json!({"data": {"organization": party, "label": "Seed clinic"}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["data"]["recordId"].as_str().unwrap();
    let target = format!("/v1/records/facilities/{id}?accessProfile=service-member");
    // The steward's ETag is bound to a different principal and profile.
    let claims = registry_breg::postgres::ClaimContext::for_compiled(
        &compiled,
        "facility",
        Some("svc-holder".into()),
        "service-member",
        None,
        vec![],
    )
    .unwrap();
    let etag = registry_breg::postgres::strong_record_etag_for_test(
        &ActingForFixture::audit_profile(),
        &claims,
        &fixture.expected.activation_id,
        id,
        1,
        &compiled.entities()["facility"].access_profiles["service-member"].readable_fields,
    )
    .unwrap();

    let mut unexpected = Vec::new();
    for (operation, method, uri, body) in [
        (
            "create",
            Method::POST,
            "/v1/records/facilities?accessProfile=service-member",
            Some(json!({"data": {"organization": party, "label": "Create clinic"}})),
        ),
        (
            "patch",
            Method::PATCH,
            target.as_str(),
            Some(json!([{"op": "replace", "path": "/data/label", "value": "Patch clinic"}])),
        ),
        ("tombstone", Method::DELETE, target.as_str(), None),
        (
            "batch",
            Method::POST,
            "/v1/records/facilities:batch?accessProfile=service-member",
            Some(json!({"items": [{
                "operation": "create", "data": {"organization": party, "label": "Batch clinic"}
            }]})),
        ),
    ] {
        let targeted = method != Method::POST;
        let operation_id = format!("records.facility.{operation}");
        for with_party in [false, true] {
            let key = format!("statement-{operation}-{with_party}");
            let mut headers = vec![("idempotency-key", key.as_str())];
            if targeted {
                headers.push(("if-match", &etag));
            }
            if with_party {
                headers.push(("registry-acting-for", &party));
            }
            let before = fixture.audit_capture.entries().len();
            let (status, response_headers, problem) = fixture
                .send(method.clone(), uri, &service, &headers, body.clone())
                .await;
            assert!(!response_headers.contains_key("registry-acting-for-actor"));
            let private = [party.as_str(), id, "svc-holder", "clinic", &key, &etag];
            let hidden = ["service-member", "test-service-client", "directory"];
            assert!(
                assert_json_absent_strings(&problem, private.into_iter().chain(hidden)).is_ok(),
                "{operation} reflected request values"
            );
            let entries = fixture.audit_capture.entries();
            assert_eq!(entries.len(), before + 1, "{operation}");
            let record = &entries[before]["record"];
            assert!(assert_json_absent_strings(record, private).is_ok());
            assert_eq!(record["phase"], "refusal");
            assert_eq!(record["operationId"], operation_id);
            assert_eq!(record["selectedAccessProfile"], "service-member");
            assert_eq!(record["recordReference"].is_string(), targeted);
            for field in ["actingForReference", "basis", "memberships"] {
                assert!(record.get(field).is_none(), "{operation} recorded {field}");
            }
            if status != StatusCode::BAD_REQUEST
                || problem["code"] != "request.acting-for-statement-required"
            {
                unexpected.push((operation, with_party, status, problem["code"].clone()));
            }
        }
    }
    let revisions: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_revision_commit_members",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    fixture.database.cleanup().await;
    assert_eq!(revisions, 3, "only the party, membership and seed facility");
    assert!(
        unexpected.is_empty(),
        "unexpected (operation, party present, status, code): {unexpected:?}"
    );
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

fn person_account_project() -> Value {
    let mut project = acting_for_project();
    let dataset = project["recordTypes"]["organization"]["primaryDataset"].clone();
    project["recordTypes"]["person"] = json!({
        "primaryDataset": dataset, "route": "people", "mutationMode": "mutable",
        "fields": [
            {"id": "name", "type": "string", "maximumLength": 80, "classification": "internal"}
        ]
    });
    project["recordTypes"]["person-account"] = json!({
        "primaryDataset": dataset, "route": "person-accounts", "mutationMode": "mutable",
        "classification": "restricted",
        "fields": [
            {"id": "person", "type": "reference", "target": "person", "required": true, "classification": "internal"},
            {"id": "principal", "type": "string", "minimumLength": 1, "maximumLength": 255, "required": true, "classification": "restricted"},
            {"id": "active", "type": "boolean", "required": true, "classification": "internal"}
        ],
        "membership": {
            "key": "person", "principal": "principal", "active": "active", "profiles": ["resident"]
        },
        "lookups": [{"id": "by-person-and-principal", "fields": ["person", "principal"]}]
    });
    project["accessProfiles"]["resident"] = json!({
        "principalClaim": "sub", "actorKind": "human", "requesterClients": ["test-client"],
        "requiredScopes": "unrestricted",
        "permissions": {"records": [{
            "recordType": "person", "operations": ["get"], "readableFields": ["name"],
            "rowBoundaries": [{"field": "id", "membership": "person-account"}]
        }]}
    });
    project["accessProfiles"]["steward"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"recordType": "person", "operations": ["create", "get"], "rowBoundaries": "unrestricted",
                   "readableFields": ["name"], "writableFields": ["name"]}),
            json!({"recordType": "person-account", "operations": ["create"], "rowBoundaries": "unrestricted",
                   "readableFields": ["active"], "writableFields": ["person", "principal", "active"]}),
        ]);
    project["accessProfiles"]["delegation-redeemer"] = json!({
        "principalClaim": "sub", "actorKind": "service", "requesterClients": ["test-service-client"],
        "requiredScopes": ["registry:delegation:redeem"],
        "permissions": {"records": [{
            "recordType": "person-account", "operations": ["lookup"], "rowBoundaries": "unrestricted",
            "lookups": [{"selector": "by-person-and-principal", "valueOrigin": "request"}],
            "readableFields": []
        }]}
    });
    project
}

#[tokio::test]
async fn delegation_redeemer_looks_up_person_account_without_reading_fields() {
    let fixture = ActingForFixture::create_with(person_account_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let (person, _) = super::create(
        &fixture.app,
        "people",
        json!({"name": "Resident"}),
        "person",
        &steward,
    )
    .await;
    let (account, _) = super::create(
        &fixture.app,
        "person-accounts",
        json!({"person": person, "principal": "holder", "active": true}),
        "account",
        &steward,
    )
    .await;

    let service = fixture.service_token("delegation-redeemer", "registry:delegation:redeem");
    let lookup = |principal: &str| {
        fixture.send(
            Method::POST,
            "/v1/records/person-accounts:lookup?accessProfile=delegation-redeemer",
            &service,
            &[],
            Some(json!({
                "selector": "by-person-and-principal",
                "values": {"person": person, "principal": principal}
            })),
        )
    };
    let (status, _, body) = lookup("holder").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["recordId"], account);
    assert_eq!(body["data"]["domainData"], json!({}));

    let (status, _, body) = lookup("other").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "lookup.unresolved");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn delegate_cannot_end_another_delegates_row() {
    let mut project = acting_for_project();
    project["actions"]["end-delegation"] = json!({
        "execution": {"mode": "immediate", "concurrency": "current-revision"},
        "inputs": [{"id": "membership", "type": "reference", "target": "membership",
                    "required": true, "classification": "internal"}],
        "commitGuards": {"targets": [{"input": "membership", "when": {"field": "active", "equals": true}}]},
        "plan": {"type": "fixed", "effects": [{
            "id": "end", "operation": "patch", "target": {"fromInput": "membership"},
            "set": {"active": {"value": false}}
        }]}
    });
    project["accessProfiles"]["delegate"] = json!({
        "principalClaim": "sub", "actorKind": "human", "requesterClients": ["test-client"],
        "requiredScopes": "unrestricted",
        "permissions": {"actions": [{
            "action": "end-delegation", "operations": ["invoke"],
            "targets": [{"recordType": "membership", "rowBoundaries": [
                {"field": "principal", "claim": "sub", "operator": "equals"}
            ]}]
        }]}
    });
    let fixture = ActingForFixture::create_with(project).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let delegate = fixture.token("alice", "");
    let org = fixture.create_org(&steward, "Party", "party").await;
    let (own, _) = fixture
        .create_membership(&steward, &org, "alice", true, None, None, "own")
        .await;
    let (other, _) = fixture
        .create_membership(&steward, &org, "bob", true, None, None, "other")
        .await;

    let read = async |id: &str| {
        let (status, _, body) = fixture
            .send(
                Method::GET,
                &format!("/v1/records/memberships/{id}?accessProfile=steward"),
                &steward,
                &[],
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["data"].clone()
    };
    let end = async |id: &str, key: &str| {
        fixture
            .send(
                Method::POST,
                "/v1/actions/end-delegation?accessProfile=delegate",
                &delegate,
                &[("idempotency-key", key)],
                Some(json!({"input": {"membership": id}})),
            )
            .await
    };

    let before = read(&other).await;
    assert_eq!(before["revisionId"], "1");
    assert_eq!(before["domainData"]["active"], true);
    let (status, _, refused) = end(&other, "end-other").await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{refused}");
    assert_eq!(refused["code"], "precondition.failed");
    assert_eq!(read(&other).await, before);
    let unchanged = read(&own).await;
    assert_eq!(unchanged["revisionId"], "1");
    assert_eq!(unchanged["domainData"]["active"], true);

    let (status, _, receipt) = end(&own, "end-own").await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    let ended = read(&own).await;
    assert_eq!(ended["revisionId"], "2");
    assert_eq!(ended["domainData"]["active"], false);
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
    // The member's only owner entry on propose-facility is a grant with no
    // membership boundary, so the owner could never reach a Proposal that
    // recorded a party. The member keeps its membership-bounded Start grant.
    project["accessProfiles"]["member"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
        .retain(|grant| grant["action"] != "propose-facility");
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

/// Start refuses a party that no owner entry the caller reaches can use,
/// before it writes anything, so the owner is never left with a Proposal it
/// cannot read, edit or submit.
#[tokio::test]
async fn real_postgres_acting_for_start_refuses_a_party_no_owner_entry_can_use() {
    let fixture = ActingForFixture::create_with(open_owner_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-oo", "membership:use open:owner");
    let org_a = fixture
        .create_org_with_owner(&steward, "OO Org A", Some("member-oo"), "oo-org-a")
        .await;
    fixture
        .create_membership(&steward, &org_a, "member-oo", true, None, None, "oo-mem-a")
        .await;
    let start_refusals = || {
        fixture
            .audit_capture
            .entries()
            .into_iter()
            .filter(|entry| {
                entry["record"]["operationId"] == "proposals.propose-facility.start"
                    && (entry["record"]["phase"] == "refusal"
                        || entry["record"]["outcome"] == "refused")
            })
            .map(|entry| entry["record"].clone())
            .collect::<Vec<_>>()
    };
    let (s, _, refused) = fixture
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
    assert_eq!(s, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["code"], "request.acting-for-not-applicable");
    assert!(
        assert_json_absent_strings(&refused, [org_a.as_str()]).is_ok(),
        "party value in the problem"
    );
    let [refusal] = start_refusals().try_into().unwrap();
    assert_eq!(refusal["selectedAccessProfile"], "member", "{refusal}");
    assert!(refusal.get("memberships").is_none(), "{refusal}");
    assert!(
        assert_json_absent_strings(&refusal, [org_a.as_str()]).is_ok(),
        "raw party in audit"
    );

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

    // Without a party the owner reaches its Proposal through the open entry.
    let (s, _, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[("idempotency-key", "oo-start-headerless")],
            Some(json!({"input": {"organization": org_a, "label": "Party A Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    assert!(started.get("actingFor").is_none(), "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    let (s, _, got) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?accessProfile=open-owner"),
            &member,
            &[],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{got}");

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
    // The Start grant is mixed the same way, so its owner entry never needs a party.
    let start = project["accessProfiles"]["member"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|grant| grant["action"] == "propose-facility")
        .unwrap();
    let organization = start["targets"]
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

/// The `propose-facility` grant of `profile` among its `kind` permissions.
fn facility_grant<'a>(project: &'a mut Value, profile: &str, kind: &str) -> &'a mut Value {
    project["accessProfiles"][profile]["permissions"][kind]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|grant| grant["action"] == "propose-facility")
        .expect("propose-facility grant")
}

/// The mirror of [`split_rebaser_project`]: `member-rebaser` holds `rebase`
/// on the member's membership-bounded, owner-role Proposal entry, while its
/// Start grant on `propose-facility` bounds its targets without any
/// membership source: every target is unrestricted. `member` requires
/// `membership:use`, so a caller holding only `membership:rebaser` sees
/// `member-rebaser` alone.
fn swapped_rebaser_project() -> Value {
    let (_, start_targets) = split_rebaser_variants()
        .into_iter()
        .find(|(variant, _)| *variant == "unrestricted")
        .expect("unrestricted variant");
    // The partyless entry is replaced whole below, so its targets do not matter.
    let mut project = split_rebaser_project(Value::Null);
    project["accessProfiles"]["member"]["requiredScopes"] = json!(["membership:use"]);
    let member_entry = facility_grant(&mut project, "member", "proposals").clone();
    *facility_grant(&mut project, "member-rebaser", "proposals") = member_entry;
    facility_grant(&mut project, "member-rebaser", "actions")["targets"] = start_targets;
    project
}

/// Asserts that the Rebase operation of `document` advertises the party
/// header with the `acting-for.not-held` code and that code's example exactly
/// when `advertised`, and keeps `request.acting-for-not-applicable` either way.
fn assert_rebase_acting_for(label: &str, document: &Value, advertised: bool) {
    let operation = &document["paths"]["/v1/proposals/{proposal_id}/rebase"]["post"];
    assert!(operation.is_object(), "{label}: Rebase is documented");
    let lists = |problem: &Value, code: &str| {
        problem["schema"]["allOf"][1]["properties"]["code"]["enum"]
            .as_array()
            .is_some_and(|codes| codes.iter().any(|listed| listed == code))
    };
    let party = operation["parameters"]
        .as_array()
        .is_some_and(|parameters| {
            parameters
                .iter()
                .any(|parameter| parameter["name"] == "Registry-Acting-For")
        });
    assert_eq!(party, advertised, "{label}: Registry-Acting-For parameter");
    let forbidden = &operation["responses"]["403"]["content"]["application/problem+json"];
    assert_eq!(
        lists(forbidden, "acting-for.not-held"),
        advertised,
        "{label}: 403 acting-for.not-held code"
    );
    assert_eq!(
        forbidden["examples"].get("acting-for.not-held").is_some(),
        advertised,
        "{label}: 403 acting-for.not-held example"
    );
    let invalid = &operation["responses"]["400"]["content"]["application/problem+json"];
    assert!(
        lists(invalid, "request.acting-for-not-applicable"),
        "{label}: 400 request.acting-for-not-applicable code"
    );
}

/// A party on Rebase needs both the Rebase entry and the Start grant paired
/// with it to name a party. When only the entry does, a party header is not
/// applicable, even for a party the caller holds, and is never `not-held`.
#[tokio::test]
async fn real_postgres_acting_for_party_on_rebase_without_a_usable_start_grant_is_not_applicable() {
    let fixture = ActingForFixture::create_with(swapped_rebaser_project()).await;
    let steward = fixture.token("steward", "records:manage membership:use");
    let member = fixture.token("member-sw", "membership:rebaser membership:use");
    let org_a = fixture
        .create_org_with_owner(&steward, "SW Org A", Some("member-sw"), "sw-org-a")
        .await;
    let unheld = fixture.create_org(&steward, "SW Org C", "sw-org-c").await;
    fixture
        .create_membership(&steward, &org_a, "member-sw", true, None, None, "sw-mem-a")
        .await;
    let (s, _, started) = fixture
        .send(
            Method::POST,
            "/v1/actions/propose-facility/proposals?accessProfile=member",
            &member,
            &[
                ("idempotency-key", "sw-start"),
                ("registry-acting-for", org_a.as_str()),
            ],
            Some(json!({"input": {"organization": org_a, "label": "Party A Clinic"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{started}");
    assert_eq!(started["actingFor"], org_a.as_str(), "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    let (s, headers, got) = fixture
        .send(
            Method::GET,
            &format!("/v1/proposals/{id}?accessProfile=member"),
            &member,
            &[("registry-acting-for", org_a.as_str())],
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{got}");
    let etag = etag_of(&headers);
    let rebase = |profile: &'static str, key: &'static str, party: String| {
        let member = member.clone();
        let id = id.clone();
        let etag = etag.clone();
        let org_a = org_a.clone();
        let fixture = &fixture;
        async move {
            fixture
                .send(
                    Method::POST,
                    &format!("/v1/proposals/{id}/rebase?accessProfile={profile}"),
                    &member,
                    &[
                        ("idempotency-key", key),
                        ("if-match", etag.as_str()),
                        ("registry-acting-for", party.as_str()),
                    ],
                    Some(json!({"input": {"organization": org_a, "label": "Rebased"}})),
                )
                .await
        }
    };

    // The Rebase entry alone could narrow to party A, but the Start grant
    // paired with it on this profile names no party.
    for (key, party) in [("sw-rb-held", &org_a), ("sw-rb-unheld", &unheld)] {
        let (s, _, refused) = rebase("member-rebaser", key, party.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{key}: {refused}");
        assert_eq!(
            refused["code"], "request.acting-for-not-applicable",
            "{key}: {refused}"
        );
    }

    // Positive control: with both grants usable, an unheld party is not held
    // and a held one is accepted.
    let (s, _, refused) = rebase("member", "sw-member-unheld", unheld.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "acting-for.not-held");
    let (s, _, rebased) = rebase("member", "sw-member-held", org_a.clone()).await;
    assert_eq!(s, StatusCode::OK, "{rebased}");
    assert_eq!(rebased["actingFor"], org_a.as_str(), "{rebased}");

    fixture.database.cleanup().await;
}

/// The static document and the caller-filtered documents, with a profile
/// selected or not, advertise the party header and `acting-for.not-held` on
/// Rebase only where a usable Rebase entry pairs with a usable Start grant.
#[tokio::test]
async fn real_postgres_acting_for_rebase_documents_omit_not_held_without_a_usable_start_pair() {
    let project = swapped_rebaser_project();
    let static_document = |project: &Value| -> Value {
        let compiled = ActingForFixture::compile(project);
        let artifact = compiled
            .artifacts()
            .get("generated/openapi.json")
            .expect("generated OpenAPI");
        serde_json::from_slice(&artifact.bytes).expect("generated OpenAPI JSON")
    };
    // Positive control: the member's Rebase entry and Start grant both name
    // a party.
    assert_rebase_acting_for("static", &static_document(&project), true);
    // Without the member's rebase, every Rebase entry in the registry pairs
    // with a Start grant that names no party.
    let mut lone = project.clone();
    facility_grant(&mut lone, "member", "proposals")["operations"]
        .as_array_mut()
        .unwrap()
        .retain(|operation| operation != "rebase");
    assert_rebase_acting_for("static lone", &static_document(&lone), false);

    let fixture = ActingForFixture::create_with(project).await;
    // Both profiles are visible to `member`; only `member-rebaser` is
    // visible to `rebaser`.
    let member = fixture.token("member-sd", "membership:rebaser membership:use");
    let rebaser = fixture.token("rebaser-sd", "membership:rebaser");
    let filtered = async |token: &str, uri: &str| {
        let request = Request::get(uri)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = send_and_check_echo(&fixture.app, request).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice::<Value>(&bytes).expect("caller-filtered OpenAPI JSON")
    };
    let member_selected = filtered(&member, "/openapi.json?accessProfile=member").await;
    let rebaser_selected = filtered(&member, "/openapi.json?accessProfile=member-rebaser").await;
    let both_unselected = filtered(&member, "/openapi.json").await;
    let rebaser_unselected = filtered(&rebaser, "/openapi.json").await;
    fixture.database.cleanup().await;

    // Positive controls: the member's own pair is usable, and with no
    // profile selected the route aggregates it.
    assert_rebase_acting_for("member selected", &member_selected, true);
    assert_rebase_acting_for("both unselected", &both_unselected, true);
    assert_rebase_acting_for("member-rebaser selected", &rebaser_selected, false);
    assert_rebase_acting_for("member-rebaser unselected", &rebaser_unselected, false);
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

    /// The keyed audit reference of a party, as an entry records it.
    fn party_reference(&self, party: &str) -> Value {
        json!(registry_breg::audit::acting_for_reference(
            &Self::audit_profile().key_hasher(),
            &self.expected.activation_id,
            party.parse().unwrap(),
        )
        .unwrap())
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
    // Neither Proposal recorded a party, so neither Apply names one.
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
/// names the recorded party too, and carries no memberships.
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
        system_apply["actingForReference"] == fixture.party_reference(&org_a),
        "{system_apply}"
    );
    assert!(system_apply.get("basis").is_none(), "{system_apply}");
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
        system_apply["actingForReference"] == fixture.party_reference(&org_a),
        "{system_apply}"
    );
    assert!(system_apply.get("basis").is_none(), "{system_apply}");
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
        tokio::time::timeout(Duration::from_secs(30), loaded.notified())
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

    async fn activate(self, project: &Value, name: &str) -> Self {
        Self {
            fixture: self.fixture.activate(project, name).await,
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
    // The worker blocks the Proposal as a manual refusal does.
    let blocked_reason: Option<String> = link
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
    assert_eq!(blocked_reason.as_deref(), Some("target-outside-party"));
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
/// Proposal still rebases without one. The Proposal is submitted so the
/// activation blocks it: this fixture activates without a verified
/// predecessor, and a draft is never blocked.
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
    let (id, _, _) = link.submit("link-manual", true).await;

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
