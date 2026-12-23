// SPDX-License-Identifier: Apache-2.0

use super::{membership_write_project, postgres_harness::TestDatabase, AlwaysReady};
use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use registry_breg::api::{authenticated_router, HttpService, ReadRuntimeIdentity};
use registry_breg::auth::{AuthenticatorIssuer, AuthorityClaimConfig, RegistryAuthenticator};
use registry_breg::compiler::compile_project_with_assets;
use registry_breg::contract::ModuleAssetSource;
use registry_breg::cursor::CursorCodec;
use registry_breg::migration::{
    apply_verified_package, ActivationDeployment, ApplyPrecondition, ApplyRoles, ApplyTimeouts,
    ApplyVerifiedPackageRequest,
};
use registry_breg::package::{
    load_package, prepare_package_with_project_assets, PackageBuildRequest, PackageLoadContext,
    PackageMigrationPlanInput, PackageSourceFile, VerifiedPackage, FIXTURE_JOURNEYS_PATH,
};
use registry_breg::postgres::{
    install_compiled_schema, managed_schema_fingerprint, ExpectedManagedCatalog,
    ExpectedRegistryIdentity, PostgresRecordMutationService, PostgresRecordReadService,
    RegistryLockKey,
};
use registry_breg::{parse_project_json, CompileProfile, CompiledRegistry};
use registry_platform_audit::AuditProfile;
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{ActorKind, DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::OnceCell;
use tower::ServiceExt as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const PACKAGE: &str = "membership-writes";
const AUDIENCE: &str = "urn:breg:membership-writes";
const MEMBER: &str = "member";
const MEMBERSHIP_WRITER: &str = "steward";
const CLAIMED: &str = "claimed";
const RECORDS: &str = "/v1/records/facilities";

struct Fixture {
    database: TestDatabase,
    registry: Arc<CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
    app: axum::Router,
    service: Arc<HttpService>,
    authenticator: Arc<RegistryAuthenticator>,
    development: axum::Router,
    mutations: Arc<PostgresRecordMutationService>,
    idp: MockIdp,
    keys: Keys,
}

struct Keys {
    allowed: String,
    second: String,
    inactive: String,
    tombstoned: String,
    foreign: String,
    membership: String,
    second_membership: String,
}

type PackageSlot = Arc<OnceCell<VerifiedPackage>>;

fn package_slot(project: &[u8], assets: &[ModuleAssetSource]) -> PackageSlot {
    // With no separate assets the project bytes are the only variable build input.
    // The verified package owns its contents. Each database still rehearses
    // and verifies its own catalog during apply.
    if !assets.is_empty() {
        return PackageSlot::default();
    }
    static PACKAGES: Mutex<BTreeMap<Vec<u8>, PackageSlot>> = Mutex::new(BTreeMap::new());
    PACKAGES
        .lock()
        .unwrap()
        .entry(project.to_vec())
        .or_default()
        .clone()
}

#[test]
fn only_identical_asset_free_projects_share_package_preparation() {
    let source = serde_json::to_vec(&membership_write_project::project()).unwrap();
    let other = serde_json::to_vec(&membership_write_project::steward_project()).unwrap();
    let first = package_slot(&source, &[]);
    assert!(Arc::ptr_eq(&first, &package_slot(&source, &[])));
    assert!(!Arc::ptr_eq(&first, &package_slot(&other, &[])));
    let assets = [ModuleAssetSource {
        module: None,
        path: "planner.rhai".into(),
        bytes: b"42".to_vec(),
    }];
    let scripted = package_slot(&source, &assets);
    assert!(!Arc::ptr_eq(&first, &scripted));
    assert!(!Arc::ptr_eq(&scripted, &package_slot(&source, &assets)));
}

impl Fixture {
    async fn create(lock_timeout: Duration) -> Self {
        Self::configured(
            lock_timeout,
            membership_write_project::project(),
            Vec::new(),
            |service| service,
        )
        .await
    }

    async fn configured(
        lock_timeout: Duration,
        project: Value,
        assets: Vec<ModuleAssetSource>,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        Self::configured_with_isolation(lock_timeout, project, assets, "repeatable read", configure)
            .await
    }

    async fn configured_with_isolation(
        lock_timeout: Duration,
        project: Value,
        assets: Vec<ModuleAssetSource>,
        isolation: &str,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        Self::configured_with_pool(lock_timeout, project, assets, isolation, 4, configure).await
    }

    async fn verify_package(
        database: &TestDatabase,
        bytes: Vec<u8>,
        assets: Vec<ModuleAssetSource>,
    ) -> VerifiedPackage {
        let compiled = compile_project_with_assets(
            &parse_project_json(&bytes).unwrap(),
            &[],
            &assets,
            CompileProfile::Production,
        )
        .expect("Production admits membership-bound Records and immediate Actions");
        database.provision_policy_roles(&compiled).await;
        let (mut migration, connection) = database.connect_migration().await;
        let tx = migration.transaction().await.unwrap();
        install_compiled_schema(&tx, &compiled, &database.runtime_role)
            .await
            .unwrap();
        let fingerprint = managed_schema_fingerprint(
            &tx,
            &database.runtime_role,
            &ExpectedManagedCatalog::compiled(&compiled),
        )
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        drop(migration);
        connection.abort();

        let prepared = prepare_package_with_project_assets(PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: "membership-writes-fixture".into(),
            schema_fingerprint: fingerprint,
            project: PackageSourceFile {
                path: "registry.json".into(),
                bytes,
            },
            modules: vec![],
            fixture_journeys: PackageSourceFile {
                path: FIXTURE_JOURNEYS_PATH.into(),
                bytes: b"apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys: []\n".to_vec(),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        }, assets.into_iter().map(|asset| PackageSourceFile {path:asset.path, bytes:asset.bytes}).collect())
        .unwrap();
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let package_root = directory.path().join("package");
        prepared.publish_to_directory(&package_root).unwrap();
        load_package(
            &package_root,
            &PackageLoadContext {
                posture: Posture::Production,
            },
        )
        .unwrap()
    }

    async fn configured_with_pool(
        lock_timeout: Duration,
        project: Value,
        assets: Vec<ModuleAssetSource>,
        isolation: &str,
        pool_size: usize,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        let bytes = serde_json::to_vec(&project).unwrap();
        let database = TestDatabase::create(pool_size).await;
        let slot = package_slot(&bytes, &assets);
        let package = slot
            .get_or_init(|| Self::verify_package(&database, bytes, assets))
            .await;
        database.provision_policy_roles(package.registry()).await;
        let identity = apply_verified_package(ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            package,
            ActivationDeployment::new("production", PACKAGE, PACKAGE),
            ApplyPrecondition::InitialActivation,
            ApplyRoles::new(&database.migration_role, &database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(5)).unwrap(),
            database.activation_audit(),
        ))
        .await
        .unwrap();
        let registry = Arc::new(package.registry().clone());
        database
            .admin
            .batch_execute(&format!(
                "ALTER ROLE \"{}\" SET default_transaction_isolation = '{isolation}'",
                database.runtime_role.as_str()
            ))
            .await
            .unwrap();
        let pool = database.runtime_config.build_pool().unwrap();
        let client = pool.get_for_test().await.unwrap();
        assert_eq!(
            client
                .query_one("SHOW transaction_isolation", &[])
                .await
                .unwrap()
                .get::<_, String>(0),
            isolation
        );
        let facility = &registry.entities()["facility"];
        assert!(client.query_one(
            "SELECT c.relrowsecurity AND c.relforcerowsecurity AND NOT (r.rolsuper OR r.rolbypassrls)
               FROM pg_catalog.pg_class c, pg_catalog.pg_roles r
              WHERE c.oid = $1::text::regclass AND r.rolname = current_user",
            &[&format!("registry_data.\"{}\"", facility.physical_table)]
        ).await.unwrap().get::<_,bool>(0));
        drop(client);
        let secret = || [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat();
        let audit =
            database.audit(AuditProfile::production_from_secret_bytes(secret().into()).unwrap());
        let cursors =
            Arc::new(CursorCodec::new(Zeroizing::new(secret()), Duration::from_secs(300)).unwrap());
        let lock_key = RegistryLockKey::derive(PACKAGE).unwrap();
        let records = Arc::new(PostgresRecordReadService::new(
            pool.clone(),
            registry.clone(),
            identity.clone(),
            lock_key,
            lock_timeout,
            audit.clone(),
            cursors.clone(),
        ));
        let destinations = event_destinations(&registry, &secret());
        let mutations = Arc::new(configure(
            PostgresRecordMutationService::new_with_event_destinations(
                pool,
                registry.clone(),
                identity.clone(),
                PACKAGE,
                lock_key,
                lock_timeout,
                audit,
                Some(Arc::new(destinations)),
            )
            .with_action_timeout_for_test(Duration::from_secs(10)),
        ));
        let service = HttpService::new(
            registry.clone(),
            ReadRuntimeIdentity {
                package_revision: identity.activation_id.clone(),
                schema_fingerprint: identity.schema_fingerprint.clone(),
            },
            records,
            Arc::new(AlwaysReady),
            cursors,
        )
        .with_postgres_mutations(mutations.clone());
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
                &registry,
                vec![issuer],
                AuthorityClaimConfig::new("sub", None),
            )
            .unwrap(),
        );
        let development = authenticated_router(
            Arc::new(
                service
                    .clone()
                    .with_declared_posture_for_test(DeclaredPosture {
                        posture: Posture::Development,
                        source: PostureSource::Flag,
                    }),
            ),
            authenticator.clone(),
        );
        let service = Arc::new(service);
        let app = authenticated_router(service.clone(), authenticator.clone());
        let steward = mint(&idp, "steward", "records:manage membership:use", &[]);
        let mut keys = Vec::new();
        for name in ["allowed", "second", "inactive", "tombstoned", "foreign"] {
            keys.push(
                request(
                    &app,
                    &steward,
                    Method::POST,
                    "/v1/records/organizations",
                    MEMBERSHIP_WRITER,
                    json!({"data":{"name":name,"owner":MEMBER}}),
                    None,
                )
                .await
                .success(StatusCode::CREATED)
                .record_id(),
            );
        }
        let [allowed, second, inactive, tombstoned, foreign]: [String; 5] =
            keys.try_into().unwrap();
        let mut membership = None;
        let mut second_membership = None;
        for (organization, active) in [
            (&allowed, true),
            (&second, true),
            (&inactive, false),
            (&tombstoned, true),
        ] {
            let result = request(
                &app,
                &steward,
                Method::POST,
                "/v1/records/memberships",
                MEMBERSHIP_WRITER,
                json!({"data":{"organization":organization,"principal":MEMBER,"active":active}}),
                None,
            )
            .await
            .success(StatusCode::CREATED);
            if organization == &allowed {
                membership = Some(result.record_id());
            } else if organization == &second {
                second_membership = Some(result.record_id());
            } else if organization == &tombstoned {
                request(
                    &app,
                    &steward,
                    Method::DELETE,
                    &format!("/v1/records/memberships/{}", result.record_id()),
                    MEMBERSHIP_WRITER,
                    Value::Null,
                    Some(result.etag()),
                )
                .await
                .success(StatusCode::OK);
            }
        }
        Self {
            database,
            registry,
            identity,
            app,
            service,
            authenticator,
            development,
            mutations,
            idp,
            keys: Keys {
                allowed,
                second,
                inactive,
                tombstoned,
                foreign,
                membership: membership.unwrap(),
                second_membership: second_membership.unwrap(),
            },
        }
    }

    fn member(&self) -> String {
        mint(&self.idp, MEMBER, "", &[])
    }

    fn steward(&self) -> String {
        mint(&self.idp, "steward", "records:manage membership:use", &[])
    }

    fn claimed(&self) -> String {
        mint(
            &self.idp,
            MEMBER,
            "records:claim",
            &[&self.keys.allowed, &self.keys.second],
        )
    }

    async fn seed(&self, key: Option<&str>, label: &str) -> Reply {
        request(
            &self.app,
            &self.steward(),
            Method::POST,
            RECORDS,
            MEMBERSHIP_WRITER,
            json!({"data":{"organization":key,"label":label}}),
            None,
        )
        .await
        .success(StatusCode::CREATED)
    }

    async fn durable_state(&self) -> Value {
        let entity = &self.registry.entities()["facility"];
        self.database.admin.query_one(
            &format!(
                "SELECT jsonb_build_array(
                   (SELECT jsonb_agg(to_jsonb(t) ORDER BY record_id) FROM registry_data.\"{}\" t),
                   (SELECT count(*) FROM registry_internal.registry_revisions),
                   (SELECT count(*) FROM registry_internal.registry_outbox),
                   (SELECT count(*) FROM registry_internal.registry_idempotency),
                   (SELECT count(*) FROM registry_internal.registry_generated_identifier_reservations),
                   (SELECT jsonb_agg(to_jsonb(c) ORDER BY entity_id, field_id, scope_values)
                      FROM registry_internal.registry_generated_identifier_counters c),
                   (SELECT jsonb_agg(to_jsonb(m) ORDER BY record_id) FROM {} m),
                   (SELECT count(*) FROM {}))",
                entity.physical_table,
                table(self, "membership"),
                table(self, "organization"),
            ),
            &[],
        ).await.unwrap().get(0)
    }

    async fn proposal_markers(&self, proposal: &Reply) -> (i64, Option<String>) {
        let id = Uuid::parse_str(proposal.body["id"].as_str().unwrap()).unwrap();
        let row = self.database.admin.query_one(
            "SELECT workflow_revision,blocked_reason FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&id],
        ).await.unwrap();
        (row.get(0), row.get(1))
    }
}

fn event_destinations(
    registry: &CompiledRegistry,
    signing_key: &[u8],
) -> registry_breg::event_destination::ActivatedEventDestinationRegistry {
    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    write_test_secret(
        &directory.path().join("events"),
        hex::encode(signing_key).as_bytes(),
    );
    let config = runtime_fixture(directory.path());
    let config = format!(
        "{config}
destinations:
  hooks:
    record-events:
      origin: https://events.example.test/
      path: /records
      networkProfile: production-https
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/events
      classificationCeiling: internal
      deliveryCeilings:
        attemptTimeoutMilliseconds: 2000
        maximumAttempts: 2
"
    );
    registry_breg::runtime_config::parse_runtime_config(&config, production_posture())
        .unwrap()
        .activate_event_destinations(registry)
        .unwrap()
}

fn write_test_secret(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn runtime_fixture(secret_root: &std::path::Path) -> String {
    include_str!("../../../../products/breg/examples/minimal/runtime.example.yaml")
        .replace("/var/lib/breg/secrets", secret_root.to_str().unwrap())
}

fn production_posture() -> DeclaredPosture {
    DeclaredPosture {
        posture: Posture::Production,
        source: PostureSource::Flag,
    }
}

fn mint(idp: &MockIdp, principal: &str, scope: &str, organizations: &[&str]) -> String {
    let mut claims = json!({"aud":AUDIENCE,"sub":principal});
    if !scope.is_empty() {
        claims["scope"] = json!(scope);
    }
    if !organizations.is_empty() {
        claims["organization"] = json!(organizations);
    }
    idp.mint_token(claims)
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Vec<u8>,
    body: Value,
}

impl Reply {
    #[track_caller]
    fn success(self, expected: StatusCode) -> Self {
        assert_eq!(self.status, expected, "{}", self.body);
        self
    }

    #[track_caller]
    fn problem(&self, status: StatusCode, code: &str) {
        assert_eq!(self.status, status, "{}", self.body);
        assert_eq!(self.body["code"], code);
        if status == StatusCode::PRECONDITION_FAILED && code == "precondition.failed" {
            assert!(self.body.get("failedCheck").is_none());
            assert!(self.body.get("guardReason").is_none());
        }
    }

    fn record_id(&self) -> String {
        self.body["data"]["recordId"].as_str().unwrap().to_owned()
    }

    fn etag(&self) -> &str {
        self.headers["etag"].to_str().unwrap()
    }

    fn normalized_bytes(&self) -> Vec<u8> {
        let trace = self.body["traceId"].as_str().unwrap();
        let bytes = std::str::from_utf8(&self.bytes).unwrap();
        bytes.replace(trace, &"0".repeat(trace.len())).into_bytes()
    }

    fn golden(&self) -> Value {
        let headers: std::collections::BTreeMap<_, _> = self
            .headers
            .iter()
            .map(|(key, value)| (key.as_str(), value.to_str().unwrap()))
            .collect();
        json!({
            "status":self.status.as_u16(),
            "headers":headers,
            "body":serde_json::from_slice::<Value>(&self.normalized_bytes()).unwrap()
        })
    }

    fn assert_same_problem_except_check(&self, other: &Self) {
        let without_check = |reply: &Self| {
            let mut answer = reply.golden();
            answer["body"]
                .as_object_mut()
                .unwrap()
                .remove("failedCheck");
            answer["headers"]
                .as_object_mut()
                .unwrap()
                .remove("content-length");
            answer
        };
        assert_eq!(without_check(self), without_check(other));
    }

    fn assert_same_problem(&self, other: &Self) {
        assert_eq!(self.status, other.status);
        assert_eq!(self.headers, other.headers);
        assert_eq!(self.normalized_bytes(), other.normalized_bytes());
    }
}

async fn request(
    app: &axum::Router,
    token: &str,
    method: Method,
    path: &str,
    profile: &str,
    body: Value,
    if_match: Option<&str>,
) -> Reply {
    request_with_key(
        app,
        token,
        method,
        path,
        profile,
        body,
        if_match,
        &Uuid::new_v4().to_string(),
    )
    .await
}

#[allow(clippy::too_many_arguments)] // Each value corresponds to a request member.
async fn request_with_key(
    app: &axum::Router,
    token: &str,
    method: Method,
    path: &str,
    profile: &str,
    body: Value,
    if_match: Option<&str>,
    key: &str,
) -> Reply {
    let content_type = if method == Method::PATCH {
        "application/json-patch+json"
    } else {
        "application/json"
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("{path}?accessProfile={profile}"))
        .header("authorization", format!("Bearer {token}"));
    if !path.contains("/ingestion-runs") {
        builder = builder.header("idempotency-key", key);
    }
    if !body.is_null() {
        builder = builder.header("content-type", content_type);
    }
    if let Some(value) = if_match {
        builder = builder.header("if-match", value);
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let (parts, body) = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap()
        .into_parts();
    let bytes = to_bytes(body, 1024 * 1024).await.unwrap().to_vec();
    let mut headers = parts.headers;
    for name in ["traceparent", "x-request-id", "date"] {
        headers.remove(name);
    }
    Reply {
        status: parts.status,
        headers,
        body: if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        },
        bytes,
    }
}

fn record(id: &str) -> String {
    format!("{RECORDS}/{id}")
}

fn patch(field: &str, value: impl Into<Value>) -> Value {
    json!([{"op":"replace","path":format!("/data/{field}"),"value":value.into()}])
}

async fn action(app: &axum::Router, token: &str, path: &str, profile: &str, input: Value) -> Reply {
    request(
        app,
        token,
        Method::POST,
        &format!("/v1/actions/{path}"),
        profile,
        json!({"input":input}),
        None,
    )
    .await
}

#[tokio::test]
async fn a_member_writes_in_their_key() {
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let source = serde_json::to_vec(&membership_write_project::project()).unwrap();
    let slot = package_slot(&source, &[]);
    let verified = slot.get().expect("the production package is reusable");
    assert_eq!(verified.posture(), Posture::Production);
    assert_eq!(verified.package_digest(), fixture.identity.package_digest);
    let member = fixture.member();
    let new = |key: &str, label: &str| json!({"data":{"organization":key,"label":label}});
    let before = fixture.durable_state().await;
    let created = request(
        &fixture.app,
        &member,
        Method::POST,
        RECORDS,
        MEMBER,
        new(&fixture.keys.allowed, "direct-create"),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    assert_eq!(created.body["data"]["revisionId"], "1");
    let path = record(&created.record_id());
    let same_key = request(
        &fixture.app,
        &member,
        Method::PATCH,
        &path,
        MEMBER,
        patch("label", "direct-patch"),
        Some(created.etag()),
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(same_key.body["data"]["revisionId"], "2");
    let cross_key = request(
        &fixture.app,
        &member,
        Method::PATCH,
        &path,
        MEMBER,
        patch("organization", fixture.keys.second.as_str()),
        Some(same_key.etag()),
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(cross_key.body["data"]["revisionId"], "3");
    assert_eq!(
        cross_key.body["data"]["domainData"]["organization"],
        fixture.keys.second
    );
    let deleted = request(
        &fixture.app,
        &member,
        Method::DELETE,
        &path,
        MEMBER,
        Value::Null,
        Some(cross_key.etag()),
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(deleted.body["data"]["revisionId"], "4");

    let batch = request(
        &fixture.app, &member, Method::POST, &format!("{RECORDS}:batch"), MEMBER,
        json!({"items":[
            {"operation":"create","data":{"organization":fixture.keys.second,"label":"batch-create"}},
            {"operation":"create","data":{"organization":fixture.keys.allowed,"label":"open"}}
        ]}), None,
    ).await.success(StatusCode::OK);
    assert_eq!(batch.body["results"].as_array().unwrap().len(), 2);
    let open = batch.body["results"][1]["record"]["recordId"]
        .as_str()
        .unwrap();
    let linked = action(
        &fixture.app,
        &member,
        "register-facility",
        MEMBER,
        json!({"organization":fixture.keys.allowed,"related":open,"label":"action-create"}),
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(linked.body["results"]["register"]["revision"], 1);
    let linked_id = linked.body["results"]["register"]["recordId"]
        .as_str()
        .unwrap();
    let read = request(
        &fixture.app,
        &member,
        Method::GET,
        &record(linked_id),
        MEMBER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(read.body["data"]["domainData"]["related"], open);
    let closed = action(
        &fixture.app,
        &member,
        "close-facility",
        MEMBER,
        json!({"facility":open}),
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(closed.body["results"]["close"]["revision"], 2);

    let (run_path, chunk) =
        announce_ingestion(&fixture, &member, &fixture.keys.allowed, "ingested").await;
    let submitted = request(
        &fixture.app,
        &member,
        Method::POST,
        &format!("{run_path}/chunks"),
        MEMBER,
        chunk,
        None,
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(submitted.body["run"]["status"], "complete");
    assert_eq!(submitted.body["run"]["committedItems"], 1);
    let after = fixture.durable_state().await;
    assert_eq!(after[1].as_i64().unwrap() - before[1].as_i64().unwrap(), 9);
    assert_eq!(after[2].as_i64().unwrap() - before[2].as_i64().unwrap(), 9);
    fixture.database.cleanup().await;
}

async fn announce_ingestion(
    fixture: &Fixture,
    token: &str,
    key: &str,
    label: &str,
) -> (String, Value) {
    let items = json!([{"operation":"create","data":{"organization":key,"label":label}}]);
    let mut source = registry_platform_canonical_json::canonicalize_json(&items[0]).unwrap();
    source.push(b'\n');
    let prefix = hex::encode(Sha256::digest(&source));
    let digest = hex::encode(Sha256::digest(
        registry_platform_canonical_json::canonicalize_json(&json!({"items":items})).unwrap(),
    ));
    let created = request(
        &fixture.app,
        token,
        Method::POST,
        &format!("{RECORDS}/ingestion-runs"),
        MEMBER,
        json!({
            "operation":"create","profileId":MEMBER,
            "packageRevision":fixture.identity.package_digest,
            "schemaFingerprint":fixture.identity.schema_fingerprint,
            "inputDigest":prefix,"inputLength":source.len(),"itemCount":1,"chunkCount":1,
            "chunkAlgorithmVersion":"greedy-canonical-http-batch-v1"
        }),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    let run_id = created.body["run"]["runId"].as_str().unwrap();
    (
        format!("{RECORDS}/ingestion-runs/{run_id}"),
        json!({"chunkIndex":0,"items":items,"digest":digest,"prefixDigest":prefix}),
    )
}

#[tokio::test]
async fn membership_refusals_match_the_claim_boundary_answer_at_each_step() {
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let member = fixture.member();
    let claimed = fixture.claimed();
    let unknown = Uuid::new_v4().to_string();
    let outside = fixture.seed(Some(&fixture.keys.foreign), "foreign").await;
    let inactive = fixture.seed(Some(&fixture.keys.inactive), "inactive").await;
    let removed = fixture
        .seed(Some(&fixture.keys.tombstoned), "removed")
        .await;
    let null = fixture.seed(None, "null-key").await;
    let visible = fixture.seed(Some(&fixture.keys.allowed), "visible").await;
    let before = fixture.durable_state().await;
    let outside_id = outside.record_id();
    let mut answers = std::collections::BTreeMap::new();
    for (posture, app) in [
        ("production", &fixture.app),
        ("development", &fixture.development),
    ] {
        for id in [
            outside_id.clone(),
            inactive.record_id(),
            removed.record_id(),
            null.record_id(),
        ] {
            for (method, body, status, code) in [
                (
                    Method::GET,
                    Value::Null,
                    StatusCode::NOT_FOUND,
                    "resource.not-found",
                ),
                (
                    Method::PATCH,
                    patch("label", "attempted-patch"),
                    StatusCode::PRECONDITION_FAILED,
                    "precondition.failed",
                ),
                (
                    Method::DELETE,
                    Value::Null,
                    StatusCode::PRECONDITION_FAILED,
                    "precondition.failed",
                ),
            ] {
                let etag = (method != Method::GET).then_some(outside.etag());
                let refusal = request(
                    app,
                    &member,
                    method.clone(),
                    &record(&id),
                    MEMBER,
                    body.clone(),
                    etag,
                )
                .await;
                let claim_refusal = request(
                    app,
                    &claimed,
                    method.clone(),
                    &record(&outside_id),
                    CLAIMED,
                    body.clone(),
                    etag,
                )
                .await;
                let missing =
                    request(app, &member, method, &record(&unknown), MEMBER, body, etag).await;
                refusal.problem(status, code);
                refusal.assert_same_problem(&claim_refusal);
                refusal.assert_same_problem(&missing);
            }
            for (endpoint, status, code) in [
                (
                    "move-facility/target-conditions",
                    StatusCode::NOT_FOUND,
                    "resource.not-found",
                ),
                (
                    "close-facility",
                    StatusCode::PRECONDITION_FAILED,
                    "precondition.failed",
                ),
            ] {
                let refusal = action(app, &member, endpoint, MEMBER, json!({"facility":id})).await;
                let claim_refusal = action(
                    app,
                    &claimed,
                    endpoint,
                    CLAIMED,
                    json!({"facility":outside_id}),
                )
                .await;
                let missing =
                    action(app, &member, endpoint, MEMBER, json!({"facility":unknown})).await;
                refusal.problem(status, code);
                refusal.assert_same_problem(&claim_refusal);
                refusal.assert_same_problem(&missing);
            }
            let availability =
                |facility: &str| json!({"targetInput":"facility","input":{"facility":facility}});
            let path = "/v1/actions/close-facility/availability";
            let refusal = request(
                app,
                &member,
                Method::POST,
                path,
                "observer",
                availability(&id),
                None,
            )
            .await;
            let claim_refusal = request(
                app,
                &claimed,
                Method::POST,
                path,
                "claim-observer",
                availability(&outside_id),
                None,
            )
            .await;
            let missing = request(
                app,
                &member,
                Method::POST,
                path,
                "observer",
                availability(&unknown),
                None,
            )
            .await;
            refusal.problem(StatusCode::NOT_FOUND, "resource.not-found");
            missing.problem(StatusCode::NOT_FOUND, "resource.not-found");
            answers.insert(format!("{posture}-availability"), refusal.golden());
            answers.insert(
                format!("{posture}-availability-claim"),
                claim_refusal.golden(),
            );
            answers.insert(format!("{posture}-availability-missing"), missing.golden());
            if posture == "development" {
                assert_eq!(refusal.body["failedCheck"], "membership");
                assert_eq!(claim_refusal.body["failedCheck"], "row-boundary");
                refusal.assert_same_problem_except_check(&claim_refusal);
                assert_eq!(missing.body["failedCheck"], "visibility");
            } else {
                refusal.assert_same_problem(&missing);
                refusal.assert_same_problem(&claim_refusal);
            }
            let undisclosed = request(
                app,
                &member,
                Method::POST,
                path,
                "limited",
                availability(&id),
                None,
            )
            .await
            .success(StatusCode::OK);
            assert_eq!(undisclosed.body["availability"]["available"], Value::Null);
            assert_eq!(undisclosed.body["availability"]["reason"], "not-disclosed");
        }

        let create = |id: Option<&str>| json!({"data":{"organization":id,"label":"denied-create"}});
        let claim_refusal = request(
            app,
            &claimed,
            Method::POST,
            RECORDS,
            CLAIMED,
            create(Some(&fixture.keys.foreign)),
            None,
        )
        .await;
        let missing = request(
            app,
            &member,
            Method::POST,
            RECORDS,
            MEMBER,
            create(Some(&unknown)),
            None,
        )
        .await;
        answers.insert(format!("{posture}-create-claim"), claim_refusal.golden());
        answers.insert(format!("{posture}-create-missing"), missing.golden());
        for body in [
            create(Some(&fixture.keys.foreign)),
            create(Some(&fixture.keys.inactive)),
            create(Some(&fixture.keys.tombstoned)),
            create(None),
            json!({"data":{"label":"missing-optional-key"}}),
        ] {
            let refusal = request(app, &member, Method::POST, RECORDS, MEMBER, body, None).await;
            refusal.problem(StatusCode::FORBIDDEN, "write.outside-boundary");
            if posture == "development" {
                assert_eq!(refusal.body["failedCheck"], "membership");
                assert_eq!(claim_refusal.body["failedCheck"], "row-boundary");
                refusal.assert_same_problem_except_check(&claim_refusal);
            } else {
                refusal.assert_same_problem(&claim_refusal);
            }
            refusal.assert_same_problem(&missing);
        }

        let denied = json!({"organization":fixture.keys.foreign,"label":"denied-action"});
        let observed = action(app, &member, "register-facility", MEMBER, denied.clone()).await;
        let twin = action(app, &claimed, "register-facility", CLAIMED, denied).await;
        // The claim boundary is decidable from the request. Membership needs
        // a live check and retains the generic precondition response.
        observed.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
        twin.assert_same_problem(&claim_refusal);
        answers.insert(
            format!("{posture}-observed-precondition"),
            observed.golden(),
        );

        let guard = |id: &str| json!({"facility":id});
        let visible_id = visible.record_id();
        let disclosed = action(
            app,
            &member,
            "close-facility",
            "observer",
            guard(&visible_id),
        )
        .await;
        disclosed.problem(StatusCode::PRECONDITION_FAILED, "action.guard-failed");
        assert_eq!(disclosed.body["guardReason"], "facility-not-open");
        let claim_disclosed =
            action(app, &claimed, "close-facility", CLAIMED, guard(&visible_id)).await;
        disclosed.assert_same_problem(&claim_disclosed);
        let concealed = action(
            app,
            &member,
            "close-facility",
            "limited",
            guard(&visible_id),
        )
        .await;
        let missing = action(app, &member, "close-facility", "limited", guard(&unknown)).await;
        concealed.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
        concealed.assert_same_problem(&missing);
        answers.insert(
            format!("{posture}-generic-precondition"),
            concealed.golden(),
        );
    }
    let answers = serde_json::to_value(answers).unwrap();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/membership_refusals.json"
    );
    if std::env::var_os("REGISTRY_BREG_WRITE_GOLDEN").is_some() {
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(&answers).unwrap()),
        )
        .unwrap();
    } else {
        let recorded: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(answers, recorded);
    }
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn availability_checks_the_action_boundary_before_conditional_field_disclosure() {
    let mut project = membership_write_project::project();
    project["recordTypes"]["facility"]
        .as_object_mut()
        .unwrap()
        .remove("constraints");
    project["recordTypes"]["facility"]["disclosureConditions"] = json!({
        "withhold-organization":{
            "when":{"field":"label","equals":"sealed"},
            "withhold":"fields","fields":["organization"],
            "exemptProfiles":["member","claimed","steward","claim-observer"]
        }
    });
    let fixture =
        Fixture::configured(Duration::from_secs(2), project, vec![], |service| service).await;
    let member = fixture.member();
    let inside = fixture.seed(Some(&fixture.keys.allowed), "sealed").await;
    let outside = fixture.seed(Some(&fixture.keys.foreign), "sealed").await;
    let before = fixture.durable_state().await;
    let path = "/v1/actions/close-facility/availability";
    let input = |id| json!({"targetInput":"facility","input":{"facility":id}});
    let refused = request(
        &fixture.app,
        &member,
        Method::POST,
        path,
        "observer",
        input(outside.record_id()),
        None,
    )
    .await;
    let missing = request(
        &fixture.app,
        &member,
        Method::POST,
        path,
        "observer",
        input(Uuid::new_v4().to_string()),
        None,
    )
    .await;
    refused.problem(StatusCode::NOT_FOUND, "resource.not-found");
    refused.assert_same_problem(&missing);

    // The same disclosure condition continues to withhold details on a target
    // covered by the selected Action grant.
    let observed = request(
        &fixture.app,
        &member,
        Method::POST,
        path,
        "observer",
        input(inside.record_id()),
        None,
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(observed.body["availability"]["reason"], "not-disclosed");
    assert_eq!(
        observed.body["availability"]["observedRevision"],
        Value::Null
    );
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn patch_validation_and_tests_precede_proposed_membership_denial() {
    let mut project = membership_write_project::project();
    project["recordTypes"]["facility"]["fields"][0]["required"] = json!(true);
    let fixture =
        Fixture::configured(Duration::from_secs(2), project, vec![], |service| service).await;
    let member = fixture.member();
    let claimed = fixture.claimed();
    let row = fixture
        .seed(Some(&fixture.keys.allowed), "patch-precedence")
        .await;
    let path = record(&row.record_id());
    let before = fixture.durable_state().await;
    let foreign = &fixture.keys.foreign;
    let cases = [
        (patch("organization", "invalid-reference"), Some("/0/value")),
        (patch("organization", Value::Null), Some("/0/value")),
        (
            json!([{"op":"remove","path":"/data/organization"}]),
            Some("/0/op"),
        ),
        (
            json!([
                {"op":"replace","path":"/data/organization","value":foreign},
                {"op":"replace","path":"/data/label","value":false}
            ]),
            Some("/1/value"),
        ),
        (
            json!([
                {"op":"test","path":"/data/label","value":"different-label"},
                {"op":"replace","path":"/data/organization","value":foreign}
            ]),
            None,
        ),
    ];
    for app in [&fixture.app, &fixture.development] {
        let member_get = request(app, &member, Method::GET, &path, MEMBER, Value::Null, None)
            .await
            .success(StatusCode::OK);
        let claim_get = request(
            app,
            &claimed,
            Method::GET,
            &path,
            CLAIMED,
            Value::Null,
            None,
        )
        .await
        .success(StatusCode::OK);
        for (body, field_path) in &cases {
            let expected = request(
                app,
                &claimed,
                Method::PATCH,
                &path,
                CLAIMED,
                body.clone(),
                Some(claim_get.etag()),
            )
            .await;
            let actual = request(
                app,
                &member,
                Method::PATCH,
                &path,
                MEMBER,
                body.clone(),
                Some(member_get.etag()),
            )
            .await;
            if let Some(field_path) = field_path {
                expected.problem(StatusCode::BAD_REQUEST, "request.invalid");
                assert_eq!(expected.body["fieldPath"], *field_path);
            } else {
                expected.problem(StatusCode::CONFLICT, "mutation.conflict");
            }
            actual.assert_same_problem(&expected);
        }
    }
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_patch_moving_a_row_to_a_key_the_caller_is_not_a_member_of_is_refused() {
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let member = fixture.member();
    let claimed = fixture.claimed();
    let row = fixture.seed(Some(&fixture.keys.allowed), "movable").await;
    let path = record(&row.record_id());
    let before = fixture.durable_state().await;
    let mut results = Vec::new();
    let unknown = Uuid::new_v4().to_string();
    for (profile, token, key) in [
        (MEMBER, &member, &fixture.keys.foreign),
        (CLAIMED, &claimed, &fixture.keys.foreign),
        (MEMBER, &member, &unknown),
    ] {
        let get = request(
            &fixture.app,
            token,
            Method::GET,
            &path,
            profile,
            Value::Null,
            None,
        )
        .await
        .success(StatusCode::OK);
        results.push(
            request(
                &fixture.app,
                token,
                Method::PATCH,
                &path,
                profile,
                patch("organization", key.as_str()),
                Some(get.etag()),
            )
            .await,
        );
    }
    results[0].problem(StatusCode::FORBIDDEN, "write.outside-boundary");
    results[0].assert_same_problem(&results[1]);
    results[0].assert_same_problem(&results[2]);
    let condition = action(
        &fixture.app,
        &member,
        "move-facility/target-conditions",
        MEMBER,
        json!({"facility":row.record_id()}),
    )
    .await
    .success(StatusCode::OK);
    for key in [&fixture.keys.foreign, &unknown] {
        request(
            &fixture.app,
            &member,
            Method::POST,
            "/v1/actions/move-facility",
            MEMBER,
            json!({
                "input":{"organization":key,"facility":row.record_id()},
                "preconditions":condition.body["preconditions"]
            }),
            None,
        )
        .await
        .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    }
    let get = request(
        &fixture.app,
        &member,
        Method::GET,
        &path,
        MEMBER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    let removed_key = request(
        &fixture.app,
        &member,
        Method::PATCH,
        &path,
        MEMBER,
        json!([{"op":"remove","path":"/data/organization"}]),
        Some(get.etag()),
    )
    .await;
    removed_key.assert_same_problem(&results[0]);
    assert_eq!(fixture.durable_state().await, before);
    request(
        &fixture.app,
        &member,
        Method::PATCH,
        &path,
        MEMBER,
        patch("label", "after-condition"),
        Some(get.etag()),
    )
    .await
    .success(StatusCode::OK);
    let after_edit = fixture.durable_state().await;
    let stale = request(
        &fixture.app,
        &member,
        Method::PATCH,
        &path,
        MEMBER,
        patch("organization", fixture.keys.foreign.as_str()),
        Some(get.etag()),
    )
    .await;
    stale.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    assert_eq!(fixture.durable_state().await, after_edit);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_membership_refusal_never_answers_service_unavailable() {
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let member = fixture.member();
    let row = fixture
        .seed(Some(&fixture.keys.allowed), "existing-label")
        .await;
    let outside = fixture
        .seed(Some(&fixture.keys.foreign), "outside-label")
        .await;
    let before = fixture.durable_state().await;
    let refused_create = json!({"operation":"create","data":{"organization":fixture.keys.foreign,"label":"existing-label"}});
    let missing_patch = json!({
        "operation":"patch","recordId":Uuid::new_v4(),"ifMatch":row.etag(),
        "patch":patch("label", "missing")
    });
    for (items, status, code) in [
        (
            json!([refused_create, missing_patch]),
            StatusCode::FORBIDDEN,
            "write.outside-boundary",
        ),
        (
            json!([missing_patch, refused_create]),
            StatusCode::PRECONDITION_FAILED,
            "precondition.failed",
        ),
        (
            json!([
                {"operation":"create","data":{"organization":fixture.keys.allowed,"label":"rolled-back"}},
                refused_create
            ]),
            StatusCode::FORBIDDEN,
            "write.outside-boundary",
        ),
    ] {
        request(
            &fixture.app,
            &member,
            Method::POST,
            &format!("{RECORDS}:batch"),
            MEMBER,
            json!({"items":items}),
            None,
        )
        .await
        .problem(status, code);
        assert_eq!(fixture.durable_state().await, before);
    }
    request(
        &fixture.app,
        &member,
        Method::POST,
        RECORDS,
        MEMBER,
        json!({"data":refused_create["data"]}),
        None,
    )
    .await
    .problem(StatusCode::FORBIDDEN, "write.outside-boundary");

    for input in [
        json!({"organization":fixture.keys.foreign,"label":"existing-label"}),
        json!({"organization":fixture.keys.allowed,"related":outside.record_id(),"label":"existing-label"}),
    ] {
        action(&fixture.app, &member, "register-facility", MEMBER, input)
            .await
            .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    }
    action(
        &fixture.app,
        &member,
        "register-pair",
        MEMBER,
        json!({"first":fixture.keys.allowed,"second":fixture.keys.foreign}),
    )
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    assert_eq!(fixture.durable_state().await, before);

    let (run_path, chunk) =
        announce_ingestion(&fixture, &member, &fixture.keys.foreign, "resumable").await;
    let chunk_path = format!("{run_path}/chunks");
    request(
        &fixture.app,
        &member,
        Method::POST,
        &chunk_path,
        MEMBER,
        chunk.clone(),
        None,
    )
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    assert_eq!(fixture.durable_state().await, before);
    let open = request(
        &fixture.app,
        &member,
        Method::GET,
        &run_path,
        MEMBER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(open.body["run"]["status"], "open");
    assert_eq!(open.body["run"]["nextChunkIndex"], 0);
    request(
        &fixture.app,
        &fixture.steward(),
        Method::POST,
        "/v1/records/memberships",
        MEMBERSHIP_WRITER,
        json!({"data":{"organization":fixture.keys.foreign,"principal":MEMBER,"active":true}}),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    let resumed = request(
        &fixture.app,
        &member,
        Method::POST,
        &chunk_path,
        MEMBER,
        chunk,
        None,
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(resumed.body["run"]["status"], "complete");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_fresh_principal_with_no_membership_lists_empty_and_cannot_write() {
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let guest = mint(&fixture.idp, "fresh", "", &[]);
    let row = fixture.seed(Some(&fixture.keys.allowed), "open").await;
    let path = record(&row.record_id());
    let listed = request(
        &fixture.app,
        &guest,
        Method::GET,
        RECORDS,
        MEMBER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(listed.body["items"], json!([]));
    request(
        &fixture.app,
        &guest,
        Method::GET,
        &path,
        MEMBER,
        Value::Null,
        None,
    )
    .await
    .problem(StatusCode::NOT_FOUND, "resource.not-found");
    request(
        &fixture.app,
        &guest,
        Method::POST,
        RECORDS,
        MEMBER,
        json!({"data":{"organization":fixture.keys.allowed,"label":"fresh"}}),
        None,
    )
    .await
    .problem(StatusCode::FORBIDDEN, "write.outside-boundary");
    for (method, body) in [
        (Method::PATCH, patch("label", "fresh")),
        (Method::DELETE, Value::Null),
    ] {
        request(
            &fixture.app,
            &guest,
            method,
            &path,
            MEMBER,
            body,
            Some(row.etag()),
        )
        .await
        .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    }
    action(
        &fixture.app,
        &guest,
        "close-facility",
        MEMBER,
        json!({"facility":row.record_id()}),
    )
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    fixture.database.cleanup().await;
}

async fn wait_for_blocker(database: &TestDatabase, blocker: i32) -> i32 {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(row) = database.admin.query_opt(
                "SELECT pid FROM pg_catalog.pg_stat_activity
                  WHERE datname = current_database() AND $1 = ANY(pg_catalog.pg_blocking_pids(pid))",
                &[&blocker],
            ).await.unwrap() {
                return row.get(0);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("the expected transaction reached its lock wait")
}

fn table(fixture: &Fixture, entity: &str) -> String {
    format!(
        "registry_data.\"{}\"",
        fixture.registry.entities()[entity].physical_table
    )
}

async fn hold_row(transaction: &tokio_postgres::Transaction<'_>, table: &str, id: &str) -> i32 {
    transaction
        .query_one(
            &format!("SELECT pg_backend_pid() FROM {table} WHERE record_id=$1 FOR UPDATE"),
            &[&Uuid::parse_str(id).unwrap()],
        )
        .await
        .unwrap()
        .get(0)
}

fn spawn_create(fixture: &Fixture, key: &str, label: &str) -> tokio::task::JoinHandle<Reply> {
    let app = fixture.app.clone();
    let token = fixture.member();
    let body = json!({"data":{"organization":key,"label":label}});
    tokio::spawn(
        async move { request(&app, &token, Method::POST, RECORDS, MEMBER, body, None).await },
    )
}

#[tokio::test]
async fn a_write_holding_the_lock_makes_the_removal_wait() {
    assert_write_makes_removal_wait(false).await;
}

#[tokio::test]
async fn record_write_first_makes_the_removal_wait() {
    assert_write_makes_removal_wait(true).await;
}

async fn assert_write_makes_removal_wait(use_steward_api: bool) {
    let lock_timeout = Duration::from_secs(10);
    let fixture = if use_steward_api {
        // An ordinary steward Patch uses the PostgreSQL role default. Use
        // READ COMMITTED for both HTTP requests so they can commit in order.
        Fixture::configured_with_isolation(
            lock_timeout,
            membership_write_project::project(),
            Vec::new(),
            "read committed",
            |service| service,
        )
        .await
    } else {
        Fixture::create(lock_timeout).await
    };
    let row = fixture
        .seed(Some(&fixture.keys.allowed), "before-write")
        .await;
    let path = record(&row.record_id());
    let member = fixture.member();
    let member_row = request(
        &fixture.app,
        &member,
        Method::GET,
        &path,
        MEMBER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    let (mut admin, admin_connection) = fixture.database.connect_admin().await;
    let blocker = admin.transaction().await.unwrap();
    let blocker_pid = hold_row(&blocker, &table(&fixture, "facility"), &row.record_id()).await;
    let app = fixture.app.clone();
    let writer = tokio::spawn(async move {
        request(
            &app,
            &member,
            Method::PATCH,
            &path,
            MEMBER,
            patch("label", "committed-before-removal"),
            Some(member_row.etag()),
        )
        .await
    });
    let writer_pid = wait_for_blocker(&fixture.database, blocker_pid).await;
    let removal = if use_steward_api {
        let path = format!("/v1/records/memberships/{}", fixture.keys.membership);
        let app = fixture.app.clone();
        let steward = fixture.steward();
        let current = request(
            &app,
            &steward,
            Method::GET,
            &path,
            MEMBERSHIP_WRITER,
            Value::Null,
            None,
        )
        .await
        .success(StatusCode::OK);
        tokio::spawn(async move {
            let revoked = request(
                &app,
                &steward,
                Method::PATCH,
                &path,
                MEMBERSHIP_WRITER,
                patch("active", false),
                Some(current.etag()),
            )
            .await
            .success(StatusCode::OK);
            assert_eq!(revoked.body["data"]["domainData"]["active"], false);
        })
    } else {
        // A separate READ COMMITTED transaction isolates the membership wait
        // from the ordinary mutation journal's revision clock. The bounded
        // writer still uses the runtime role's REPEATABLE READ default.
        let (remover, removal_connection) = fixture.database.connect_admin().await;
        let membership = &fixture.registry.entities()["membership"];
        let sql = format!(
            "UPDATE {} SET \"{}\"=false WHERE record_id=$1",
            table(&fixture, "membership"),
            membership.fields["active"].physical_name,
        );
        let membership_id = Uuid::parse_str(&fixture.keys.membership).unwrap();
        tokio::spawn(async move {
            assert_eq!(remover.execute(&sql, &[&membership_id]).await.unwrap(), 1);
            removal_connection.abort();
        })
    };
    wait_for_blocker(&fixture.database, writer_pid).await;
    blocker.commit().await.unwrap();
    writer.await.unwrap().success(StatusCode::OK);
    removal.await.unwrap();
    admin_connection.abort();
    request(
        &fixture.app,
        &fixture.member(),
        Method::GET,
        &record(&row.record_id()),
        MEMBER,
        Value::Null,
        None,
    )
    .await
    .problem(StatusCode::NOT_FOUND, "resource.not-found");
    let committed = request(
        &fixture.app,
        &fixture.steward(),
        Method::GET,
        &record(&row.record_id()),
        MEMBERSHIP_WRITER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(
        committed.body["data"]["domainData"]["label"],
        "committed-before-removal"
    );
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn record_removal_first_refuses_the_write() {
    let fixture = Fixture::create(Duration::from_secs(10)).await;
    let before = fixture.durable_state().await;
    let app = fixture.app.clone();
    let member = fixture.member();
    let body =
        json!({"data":{"organization":fixture.keys.allowed,"label":"revoked-before-create"}});
    after_steward_removal(&fixture, async move {
        request(&app, &member, Method::POST, RECORDS, MEMBER, body, None).await
    })
    .await
    .problem(StatusCode::FORBIDDEN, "write.outside-boundary");
    // The steward records its own removal. The refused writer creates no facility.
    assert_eq!(fixture.durable_state().await[0], before[0]);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_lock_wait_past_lock_timeout_answers_service_unavailable() {
    let fixture = Fixture::create(Duration::from_millis(250)).await;
    let (mut admin, connection) = fixture.database.connect_admin().await;
    let blocker = admin.transaction().await.unwrap();
    hold_row(
        &blocker,
        &table(&fixture, "membership"),
        &fixture.keys.membership,
    )
    .await;
    let before = fixture.durable_state().await;
    spawn_create(&fixture, &fixture.keys.allowed, "bounded-lock-wait")
        .await
        .unwrap()
        .problem(StatusCode::SERVICE_UNAVAILABLE, "service.unavailable");
    assert_eq!(fixture.durable_state().await, before);
    blocker.rollback().await.unwrap();
    spawn_create(&fixture, &fixture.keys.allowed, "bounded-lock-wait")
        .await
        .unwrap()
        .success(StatusCode::CREATED);
    connection.abort();
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn an_action_cannot_invalidate_its_own_membership_proof() {
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let maintainer = mint(&fixture.idp, MEMBER, "records:retire", &[]);
    let before = fixture.durable_state().await;
    for action_id in [
        "register-and-retire-membership",
        "retire-membership-and-register",
    ] {
        action(
            &fixture.app, &maintainer, action_id, "maintainer",
            json!({"organization":fixture.keys.allowed,"membership":fixture.keys.membership,"label":"rolled-back-action"}),
        ).await.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
        assert_eq!(fixture.durable_state().await, before);
    }

    action(
        &fixture.app,
        &maintainer,
        "register-in-created-organization",
        "maintainer",
        json!({"label":"reserved-reference"}),
    )
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn package_admission_precedes_sorted_membership_locks() {
    let fixture = Fixture::create(Duration::from_secs(10)).await;
    let (mut admin, connection) = fixture.database.connect_admin().await;
    let package = admin.transaction().await.unwrap();
    let package_key = RegistryLockKey::derive(PACKAGE).unwrap().get();
    package
        .query_one("SELECT pg_advisory_xact_lock($1)", &[&package_key])
        .await
        .unwrap();
    let package_pid = package
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);

    let membership_table = table(&fixture, "membership");
    let key_column =
        &fixture.registry.entities()["membership"].fields["organization"].physical_name;
    let key_for = |key: &str| Uuid::parse_str(key).unwrap();
    let mut keys = [
        key_for(&fixture.keys.allowed),
        key_for(&fixture.keys.second),
    ];
    keys.sort();
    let (mut last, last_connection) = fixture.database.connect_admin().await;
    let last = last.transaction().await.unwrap();
    let last_pid = last.query_one(
        &format!("SELECT pg_backend_pid() FROM {membership_table} WHERE \"{key_column}\"=$1 FOR UPDATE"),
        &[&keys[1]],
    ).await.unwrap().get(0);

    let app = fixture.app.clone();
    let member = fixture.member();
    let batch =
        tokio::spawn(async move {
            request(
            &app, &member, Method::POST, &format!("{RECORDS}:batch"), MEMBER,
            json!({"items":[
                {"operation":"create","data":{"organization":keys[1],"label":"lock-order-last"}},
                {"operation":"create","data":{"organization":keys[0],"label":"lock-order-first"}}
            ]}), None,
        ).await
        });
    let writer_pid = wait_for_blocker(&fixture.database, package_pid).await;
    let nowait =
        format!("SELECT 1 FROM {membership_table} WHERE \"{key_column}\"=$1 FOR UPDATE NOWAIT");
    fixture
        .database
        .admin
        .query_one(&nowait, &[&keys[0]])
        .await
        .unwrap();
    package.commit().await.unwrap();
    assert_eq!(
        wait_for_blocker(&fixture.database, last_pid).await,
        writer_pid
    );
    let error = fixture
        .database
        .admin
        .query_one(&nowait, &[&keys[0]])
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE)
    );
    last.commit().await.unwrap();
    batch.await.unwrap().success(StatusCode::OK);
    last_connection.abort();
    connection.abort();
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn action_rechecks_drifted_keys_for_current_revision_and_unconditioned_links() {
    let fixture = Fixture::create(Duration::from_secs(10)).await;
    for is_link in [false, true] {
        let row = fixture.seed(Some(&fixture.keys.allowed), "open").await;
        let (mut target_owner, target_connection) = fixture.database.connect_admin().await;
        let move_key = target_owner.transaction().await.unwrap();
        let facility = &fixture.registry.entities()["facility"];
        let organization = &facility.fields["organization"].physical_name;
        let target_pid = move_key
            .query_one(
                &format!(
                    "UPDATE {} SET \"{organization}\"=$1, record_revision=record_revision+1
                 WHERE record_id=$2 RETURNING pg_backend_pid()",
                    table(&fixture, "facility")
                ),
                &[
                    &Uuid::parse_str(&fixture.keys.second).unwrap(),
                    &Uuid::parse_str(&row.record_id()).unwrap(),
                ],
            )
            .await
            .unwrap()
            .get(0);

        let membership = &fixture.registry.entities()["membership"];
        let key = &membership.fields["organization"].physical_name;
        let active = &membership.fields["active"].physical_name;
        let (mut membership_owner, membership_connection) = fixture.database.connect_admin().await;
        let disabling_destination = membership_owner.transaction().await.unwrap();
        let destination_pid = disabling_destination
            .query_one(
                &format!(
                "UPDATE {} SET \"{active}\"=false WHERE \"{key}\"=$1 RETURNING pg_backend_pid()",
                table(&fixture, "membership")
            ),
                &[&Uuid::parse_str(&fixture.keys.second).unwrap()],
            )
            .await
            .unwrap()
            .get(0);
        let app = fixture.app.clone();
        let member = fixture.member();
        let source = fixture.keys.allowed.clone();
        let target = row.record_id();
        let requested = tokio::spawn(async move {
            if is_link {
                action(
                    &app,
                    &member,
                    "register-facility",
                    MEMBER,
                    json!({"organization":source,"related":target,"label":"linked-after-move"}),
                )
                .await
            } else {
                action(
                    &app,
                    &member,
                    "close-facility",
                    MEMBER,
                    json!({"facility":target}),
                )
                .await
            }
        });
        let writer_pid = wait_for_blocker(&fixture.database, target_pid).await;
        move_key.commit().await.unwrap();
        assert_eq!(
            wait_for_blocker(&fixture.database, destination_pid).await,
            writer_pid
        );
        disabling_destination.commit().await.unwrap();
        requested
            .await
            .unwrap()
            .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
        let steward = fixture.steward();
        let path = record(&row.record_id());
        let get = request(
            &fixture.app,
            &steward,
            Method::GET,
            &path,
            MEMBERSHIP_WRITER,
            Value::Null,
            None,
        )
        .await
        .success(StatusCode::OK);
        assert_eq!(get.body["data"]["domainData"]["label"], "open");
        assert_eq!(get.body["data"]["revisionId"], "2");
        fixture
            .database
            .admin
            .execute(
                &format!(
                    "UPDATE {} SET \"{active}\"=true WHERE \"{key}\"=$1",
                    table(&fixture, "membership")
                ),
                &[&Uuid::parse_str(&fixture.keys.second).unwrap()],
            )
            .await
            .unwrap();
        request(
            &fixture.app,
            &steward,
            Method::PATCH,
            &path,
            MEMBERSHIP_WRITER,
            patch("label", format!("moved-{is_link}")),
            Some(get.etag()),
        )
        .await
        .success(StatusCode::OK);
        target_connection.abort();
        membership_connection.abort();
    }
    fixture.database.cleanup().await;
}

fn with_evidence() -> (Value, Vec<ModuleAssetSource>) {
    let mut project = membership_write_project::project();
    project["evidenceProviders"] = json!({
        "farmer-registry":{
            "contracts":"evidence/farmer-contracts.json",
            "subjectResolution":"trusted-provider-exact-selector"
        }
    });
    let original = project["actions"]["register-facility"].clone();
    let grant = project["accessProfiles"]["member"]["permissions"]["actions"][0].clone();
    for id in [
        "register-with-commit-evidence",
        "register-with-function-evidence",
    ] {
        let mut action = original.clone();
        action["inputs"] = json!([
            original["inputs"][0].clone(),
            original["inputs"][2].clone(),
            {"id":"farmer-number","type":"string","minimumLength":3,"maximumLength":77,
             "required":true,"classification":"internal"}
        ]);
        let mut permission = grant.clone();
        permission["action"] = json!(id);
        if id == "register-with-commit-evidence" {
            action["plan"]["effects"][0]["set"]
                .as_object_mut()
                .unwrap()
                .remove("related");
            action["commitGuards"] = json!({"evidence":[{
                "id":"farmer-status","provider":"farmer-registry",
                "requirement":"urn:example:farmer:status-v1",
                "subjects":{"farmer":{"profile":"farmer-number-v1",
                    "selectors":{"farmer-number":{"type":"input","input":"farmer-number"}}}},
                "when":{"output":"active","equals":true}, "maximumObservationAgeSeconds":60
            }]});
        } else {
            action["plan"] = json!({"type":"scripted","actionPlan":"register-with-evidence",
                "inputs":["organization","label","farmer-number"],
                "writes":[{"id":"register","target":{"recordType":"facility"},"operation":"create",
                    "fields":["organization","label"]}]
            });
            action["evidence"] = json!([{
                "id":"farmer-status","provider":"farmer-registry",
                "requirement":"urn:example:farmer:status-v1",
                "subjects":{"farmer":{"profile":"farmer-number-v1"}},
                "outputs":["active"],"maximumObservationAgeSeconds":60
            }]);
        }
        project["actions"][id] = action;
        project["accessProfiles"]["member"]["permissions"]["actions"]
            .as_array_mut()
            .unwrap()
            .push(permission);
    }
    project["actionPlans"] = json!({
        "register-with-evidence":{
            "runtime":"rhai","source":"scripts/register-with-evidence.rhai",
            "entrypoint":"plan","abi":"registry.action-plan/v1","capabilities":["evidence"]
        }
    });
    let assets = [
        (
            "evidence/farmer-contracts.json",
            include_bytes!("../../../../products/breg/acceptance/farmer-landholding-evidence/evidence/farmer-contracts.json").as_slice(),
        ),
        (
            "scripts/register-with-evidence.rhai",
            br#"fn plan(ctx) {
                let subjects = #{farmer: #{"farmer-number": ctx.inputs["farmer-number"]}};
                evidence::resolve("farmer-status", subjects);
                #{effects: [#{id:"register", set: #{
                    organization: #{fromInput:"organization"}, label: ctx.inputs["label"]
                }}]}
            }"#.as_slice(),
        ),
    ].into_iter().map(|(path, bytes)| ModuleAssetSource {
        module: None, path: path.to_owned(), bytes: bytes.to_vec(),
    }).collect();
    (project, assets)
}

#[tokio::test]
async fn evidence_admission_refuses_unsatisfiable_membership_and_replays_without_acquisition() {
    use registry_breg::action_evidence::ActionEvidenceEvaluator;
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let provider = super::action_evidence_provider::EvidenceProvider::start_with_key(key).await;
    let (project, assets) = with_evidence();
    let fixture = Fixture::configured(Duration::from_secs(2), project, assets, |service| {
        service.with_evidence_evaluator(Arc::new(ActionEvidenceEvaluator::new(provider.client())))
    })
    .await;
    let member = fixture.member();
    let before = fixture.durable_state().await;
    for action_id in [
        "register-with-commit-evidence",
        "register-with-function-evidence",
    ] {
        let input = |organization: &str| {
            json!({
                "organization":organization,"label":action_id,"farmerNumber":"DEMO-1"
            })
        };
        let calls = provider.calls();
        action(
            &fixture.app,
            &member,
            action_id,
            MEMBER,
            input(&fixture.keys.foreign),
        )
        .await
        .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
        assert_eq!(provider.calls(), calls);
        if calls == 0 {
            assert_eq!(fixture.durable_state().await, before);
        }
        let body = json!({"input":input(&fixture.keys.allowed)});
        let path = format!("/v1/actions/{action_id}");
        let first = request_with_key(
            &fixture.app,
            &member,
            Method::POST,
            &path,
            MEMBER,
            body.clone(),
            None,
            action_id,
        )
        .await
        .success(StatusCode::OK);
        assert_eq!(provider.calls(), calls + 1);
        let replay = request_with_key(
            &fixture.app,
            &member,
            Method::POST,
            &path,
            MEMBER,
            body,
            None,
            action_id,
        )
        .await
        .success(StatusCode::OK);
        assert_eq!(first.bytes, replay.bytes);
        assert_eq!(provider.calls(), calls + 1);
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn evidence_admission_requires_a_permitted_value_for_the_only_patch_field() {
    use registry_breg::action_evidence::ActionEvidenceEvaluator;
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

    let (mut project, mut assets) = with_evidence();
    let action_id = "move-with-evidence";
    let mut action_source = project["actions"]["move-facility"].clone();
    action_source["inputs"]
        .as_array_mut()
        .unwrap()
        .push(project["actions"]["register-with-function-evidence"]["inputs"][2].clone());
    action_source["evidence"] =
        project["actions"]["register-with-function-evidence"]["evidence"].clone();
    action_source["plan"] = json!({
        "type":"scripted","actionPlan":action_id,"inputs":["facility","organization","farmer-number"],
        "writes":[{"id":"move","target":{"fromInput":"facility"},"operation":"patch",
                   "fields":["organization"]}]
    });
    project["actions"][action_id] = action_source;
    let member_actions = project["accessProfiles"]["member"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap();
    let mut grant = member_actions
        .iter()
        .find(|grant| grant["action"] == "move-facility")
        .unwrap()
        .clone();
    grant["action"] = json!(action_id);
    member_actions.push(grant);
    let script = "scripts/move-with-evidence.rhai";
    project["actionPlans"][action_id] = json!({
        "runtime":"rhai","source":script,"entrypoint":"plan",
        "abi":"registry.action-plan/v1","capabilities":["evidence"]
    });
    assets.push(ModuleAssetSource {
        module: None,
        path: script.to_owned(),
        bytes: br#"fn plan(ctx) {
            let subjects = #{farmer: #{"farmer-number": ctx.inputs["farmer-number"]}};
            evidence::resolve("farmer-status", subjects);
            #{effects: [#{id:"move", set: #{organization: #{fromInput:"organization"}}}]}
        }"#
        .to_vec(),
    });

    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let provider = super::action_evidence_provider::EvidenceProvider::start_with_key(key).await;
    let fixture = Fixture::configured(Duration::from_secs(2), project, assets, |service| {
        service.with_evidence_evaluator(Arc::new(ActionEvidenceEvaluator::new(provider.client())))
    })
    .await;
    let member = fixture.member();
    let row = fixture
        .seed(Some(&fixture.keys.allowed), "evidence-move")
        .await;
    let id = row.record_id();
    let conditions = action(
        &fixture.app,
        &member,
        "move-with-evidence/target-conditions",
        MEMBER,
        json!({"facility":id}),
    )
    .await
    .success(StatusCode::OK);
    let body = |organization| {
        json!({
            "input":{"facility":id,"organization":organization,"farmerNumber":"DEMO-1"},
            "preconditions":conditions.body["preconditions"]
        })
    };
    let path = "/v1/actions/move-with-evidence";
    let before = fixture.durable_state().await;
    request(
        &fixture.app,
        &member,
        Method::POST,
        path,
        MEMBER,
        body(&fixture.keys.foreign),
        None,
    )
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    assert_eq!(provider.calls(), 0);
    assert_eq!(fixture.durable_state().await, before);
    request(
        &fixture.app,
        &member,
        Method::POST,
        path,
        MEMBER,
        body(&fixture.keys.second),
        None,
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(provider.calls(), 1);
    fixture.database.cleanup().await;
}

const MEMBERSHIP_FILE: &[u8] = b"fixture attachment";
const FILE_ACTION: &str = "/v1/actions/register-facility";

fn membership_file_project(with_proposal: bool) -> Value {
    let mut project = if with_proposal {
        membership_write_project::proposal_project()
    } else {
        membership_write_project::project()
    };
    let slot = json!({
        "id":"support","maximumBytes":4096,"contentTypes":["text/plain"],
        "classification":"restricted"
    });
    let mut record_slot = slot.clone();
    record_slot["writeOnce"] = json!(true);
    project["recordTypes"]["facility"]["attachments"] = json!([record_slot]);
    let promotion = json!({"support":{"fromAttachment":"support"}});
    project["actions"]["register-facility"]["plan"]["effects"][0]["attachments"] =
        promotion.clone();
    if with_proposal {
        // A shared sequence would serialize the creates before the file work.
        project["recordTypes"]["facility"]["fields"]
            .as_array_mut()
            .unwrap()
            .retain(|field| field["id"] != "number");
        for profile in project["accessProfiles"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            if let Some(grants) = profile
                .pointer_mut("/permissions/records")
                .and_then(Value::as_array_mut)
            {
                for grant in grants
                    .iter_mut()
                    .filter(|grant| grant["recordType"] == "facility")
                {
                    if let Some(fields) = grant["readableFields"].as_array_mut() {
                        fields.retain(|field| field != "number");
                    }
                }
            }
        }
        let mut proposal_slot = slot;
        proposal_slot["required"] = json!(true);
        project["actions"]["propose-facility"]["execution"]["proposal"]["attachments"] =
            json!([proposal_slot]);
        project["actions"]["propose-facility"]["plan"]["effects"][0]["attachments"] = promotion;
        for profile in ["member", "claimed"] {
            let grants = project["accessProfiles"][profile]["permissions"]["proposals"]
                .as_array_mut()
                .unwrap();
            let grant = grants
                .iter_mut()
                .find(|grant| grant["action"] == "propose-facility")
                .unwrap();
            grant["readableAttachments"] = json!(["support"]);
            grant["writableAttachments"] = json!(["support"]);
        }
    }
    project
}

#[derive(Default)]
struct MembershipPutObserver {
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

struct MembershipS3 {
    storage: registry_breg::attachment_storage::AttachmentStorage,
    requests: Arc<std::sync::atomic::AtomicUsize>,
    puts: Arc<std::sync::atomic::AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for MembershipS3 {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn membership_s3(put_observer: Option<Arc<MembershipPutObserver>>) -> MembershipS3 {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let requests = Arc::new(AtomicUsize::new(0));
    let calls = requests.clone();
    let puts = Arc::new(AtomicUsize::new(0));
    let put_count = puts.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let bytes = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let app = axum::Router::new().fallback(move |
            method: Method, uri: axum::extract::OriginalUri, body: axum::body::Bytes,
        | {
            let calls = calls.clone();
            let bytes = bytes.clone();
            let put_count = put_count.clone();
            let put_observer = put_observer.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                match method {
                    Method::GET if uri.query().is_some() => (
                        StatusCode::OK,
                        b"<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/>".to_vec(),
                    ),
                    Method::PUT => {
                        put_count.fetch_add(1, Ordering::SeqCst);
                        if let Some(observer) = put_observer {
                            observer.entered.notify_one();
                            observer.resume.notified().await;
                        }
                        *bytes.lock().await = body.to_vec();
                        (StatusCode::OK, Vec::new())
                    }
                    Method::GET => (StatusCode::OK, bytes.lock().await.clone()),
                    _ => (StatusCode::METHOD_NOT_ALLOWED, Vec::new()),
                }
            }
        });
        axum::serve(listener, app).await.unwrap();
    });
    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    for name in ["access", "key"] {
        write_test_secret(
            &directory.path().join(name),
            Uuid::new_v4().simple().to_string().as_bytes(),
        );
    }
    let config = runtime_fixture(directory.path());
    let config = format!(
        "{config}\nattachmentStorage:\n  type: s3\n  url: {endpoint}\n  bucket: member-files\n  region: us-east-1\n  accessKeyIdRef: secret:file/access\n  secretAccessKeyRef: secret:file/key\n"
    );
    let config = registry_breg::runtime_config::parse_runtime_config(
        &config,
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        },
    )
    .unwrap();
    let storage = config.activate_attachment_storage(PACKAGE).await.unwrap();
    MembershipS3 {
        storage,
        requests,
        puts,
        server,
    }
}

fn membership_file_body(organization: &str, label: &str) -> Value {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    json!({
        "input":{"organization":organization,"label":label},
        "attachments":{"support":{"contentType":"text/plain",
            "sha256":hex::encode(Sha256::digest(MEMBERSHIP_FILE)),
            "content":STANDARD.encode(MEMBERSHIP_FILE)
        }}
    })
}

#[tokio::test]
async fn a_membership_refusal_leaves_s3_staging_unchanged() {
    use std::sync::atomic::Ordering;

    let s3 = membership_s3(None).await;
    let fixture = Fixture::configured(
        Duration::from_secs(2),
        membership_file_project(false),
        vec![],
        |service| service.with_attachment_storage(s3.storage.clone()),
    )
    .await;

    let durable_before = fixture.durable_state().await;
    let calls_before = s3.requests.load(Ordering::SeqCst);
    request(
        &fixture.app,
        &fixture.member(),
        Method::POST,
        FILE_ACTION,
        MEMBER,
        membership_file_body(&fixture.keys.foreign, "attachment-refusal"),
        None,
    )
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    assert_eq!(s3.requests.load(Ordering::SeqCst), calls_before);
    assert_eq!(fixture.durable_state().await, durable_before);
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM registry_internal.registry_attachment_blobs),
                (SELECT count(*) FROM registry_internal.registry_record_attachments)",
            &[],
        )
        .await
        .unwrap();
    assert_eq!((row.get::<_, i64>(0), row.get::<_, i64>(1)), (0, 0));
    let valid_body = membership_file_body(&fixture.keys.allowed, "attachment-accepted");
    let token = fixture.member();
    let endpoint = FILE_ACTION;
    let first = request_with_key(
        &fixture.app,
        &token,
        Method::POST,
        endpoint,
        MEMBER,
        valid_body.clone(),
        None,
        "attachment-accepted",
    )
    .await
    .success(StatusCode::OK);
    let calls_after_write = s3.requests.load(Ordering::SeqCst);
    assert!(calls_after_write > calls_before);
    let replay = request_with_key(
        &fixture.app,
        &token,
        Method::POST,
        endpoint,
        MEMBER,
        valid_body,
        None,
        "attachment-accepted",
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(first.bytes, replay.bytes);
    assert_eq!(s3.requests.load(Ordering::SeqCst), calls_after_write);
    let state: String = fixture
        .database
        .admin
        .query_one(
            "SELECT state FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(state, "live");
    fixture.database.cleanup().await;
}

async fn membership_file_action(fixture: &Fixture, token: &str, body: &Value, key: &str) -> Reply {
    request_with_key(
        &fixture.app,
        token,
        Method::POST,
        FILE_ACTION,
        MEMBER,
        body.clone(),
        None,
        key,
    )
    .await
}

async fn file_commit_state(fixture: &Fixture) -> (i64, i64, i64, i64) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT latest_position,
                (SELECT count(*) FROM registry_internal.registry_record_attachments),
                (SELECT count(*) FROM registry_internal.registry_idempotency),
                (SELECT count(*) FROM registry_internal.registry_proposal_applications)
           FROM registry_internal.registry_commit_head",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1), row.get(2), row.get(3))
}

async fn assert_file_commit_members(
    fixture: &Fixture,
    previous_position: i64,
    expected: i64,
) -> Vec<String> {
    let hash = hex::encode(Sha256::digest(MEMBERSHIP_FILE));
    let rows = fixture
        .database
        .admin
        .query(
            "SELECT m.record_id::text, m.record_revision, m.commit_position, a.sha256, b.state
           FROM registry_internal.registry_revision_commit_members m
           JOIN registry_internal.registry_record_attachments a
             ON (a.entity_id, a.record_id, a.attached_revision) =
                (m.entity_id, m.record_id, m.record_revision)
           JOIN registry_internal.registry_attachment_blobs b ON b.sha256 = a.sha256
          WHERE m.entity_id = 'facility' AND a.slot_id = 'support' AND a.erased_at IS NULL
            AND m.commit_position > $1
          ORDER BY m.commit_position",
            &[&previous_position],
        )
        .await
        .unwrap();
    assert_eq!(rows.len() as i64, expected);
    rows.iter()
        .enumerate()
        .map(|(index, row)| {
            assert_eq!(row.get::<_, i64>(1), 1);
            assert_eq!(row.get::<_, i64>(2), previous_position + index as i64 + 1);
            assert_eq!(row.get::<_, String>(3), hash);
            assert_eq!(row.get::<_, String>(4), "live");
            row.get(0)
        })
        .collect()
}

#[tokio::test]
async fn membership_file_action_commits_and_replays_with_one_ordinary_connection() {
    use std::sync::atomic::Ordering;

    let observer = Arc::new(MembershipPutObserver::default());
    let s3 = membership_s3(Some(observer.clone())).await;
    let fixture = Fixture::configured_with_pool(
        Duration::from_secs(2),
        membership_file_project(false),
        vec![],
        "repeatable read",
        1,
        |service| service.with_attachment_storage(s3.storage.clone()),
    )
    .await;
    let token = fixture.member();
    let before = file_commit_state(&fixture).await;
    let durable_before = fixture.durable_state().await;
    let body = membership_file_body(&fixture.keys.allowed, "one-connection");
    let key = "one-connection-file";
    let (reply, ()) = tokio::time::timeout(Duration::from_secs(12), async {
        tokio::join!(
            membership_file_action(&fixture, &token, &body, key),
            async {
                observer.entered.notified().await;
                let state: String = fixture
                    .database
                    .admin
                    .query_one(
                        "SELECT state FROM registry_internal.registry_attachment_blobs",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(state, "staged");
                assert_eq!(file_commit_state(&fixture).await, before);
                assert_eq!(fixture.durable_state().await, durable_before);
                observer.resume.notify_one();
            },
        )
    })
    .await
    .expect("the single ordinary connection and staging connection settle");
    let reply = reply.success(StatusCode::OK);
    let committed = (before.0 + 1, before.1 + 1, before.2 + 1, before.3);
    assert_eq!(file_commit_state(&fixture).await, committed);
    let ids = assert_file_commit_members(&fixture, before.0, 1).await;
    assert_eq!(reply.body["results"]["register"]["recordId"], ids[0]);
    assert_eq!(s3.puts.load(Ordering::SeqCst), 1);

    let replay = tokio::time::timeout(
        Duration::from_secs(5),
        membership_file_action(&fixture, &token, &body, key),
    )
    .await
    .expect("the receipt replays without waiting for another PUT")
    .success(StatusCode::OK);
    assert_eq!(replay.bytes, reply.bytes);
    assert_eq!(file_commit_state(&fixture).await, committed);
    assert_eq!(s3.puts.load(Ordering::SeqCst), 1);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn membership_file_action_rolls_back_after_a_completed_put() {
    use registry_breg::mutation::MutationFaultPoint;
    use std::sync::atomic::Ordering;

    let s3 = membership_s3(None).await;
    let fixture = Fixture::configured(
        Duration::from_secs(2),
        membership_file_project(false),
        vec![],
        |service| service.with_attachment_storage(s3.storage.clone()),
    )
    .await;
    let faulted = Arc::new(
        (*fixture.mutations)
            .clone()
            .with_fault_for_test(MutationFaultPoint::BeforeCommit),
    );
    let faulted_app = authenticated_router(
        Arc::new((*fixture.service).clone().with_postgres_mutations(faulted)),
        fixture.authenticator.clone(),
    );
    let before = file_commit_state(&fixture).await;
    let durable_before = fixture.durable_state().await;
    let body = membership_file_body(&fixture.keys.allowed, "rolled-back-file");
    let token = fixture.member();
    let key = "rolled-back-file";
    let reply = request_with_key(
        &faulted_app,
        &token,
        Method::POST,
        FILE_ACTION,
        MEMBER,
        body.clone(),
        None,
        key,
    )
    .await;
    assert_eq!(
        reply.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        reply.body
    );
    assert_eq!(s3.puts.load(Ordering::SeqCst), 1);
    assert_eq!(file_commit_state(&fixture).await, before);
    assert_eq!(fixture.durable_state().await, durable_before);
    let state: String = fixture
        .database
        .admin
        .query_one(
            "SELECT state FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(state, "staged");
    let retry = membership_file_action(&fixture, &token, &body, key)
        .await
        .success(StatusCode::OK);
    let committed = (before.0 + 1, before.1 + 1, before.2 + 1, before.3);
    assert_eq!(file_commit_state(&fixture).await, committed);
    let ids = assert_file_commit_members(&fixture, before.0, 1).await;
    assert_eq!(retry.body["results"]["register"]["recordId"], ids[0]);
    assert_eq!(s3.puts.load(Ordering::SeqCst), 2);
    let replay = membership_file_action(&fixture, &token, &body, key)
        .await
        .success(StatusCode::OK);
    assert_eq!(retry.bytes, replay.bytes);
    assert_eq!(file_commit_state(&fixture).await, committed);
    assert_eq!(s3.puts.load(Ordering::SeqCst), 2);
    drop(faulted_app);

    fixture.database.cleanup().await;
}

#[tokio::test]
async fn database_membership_file_action_records_bytes_with_its_revision() {
    let fixture = Fixture::configured(
        Duration::from_secs(2),
        membership_file_project(false),
        vec![],
        |service| service,
    )
    .await;
    let before = file_commit_state(&fixture).await;
    let body = membership_file_body(&fixture.keys.allowed, "database-file");
    let reply = membership_file_action(&fixture, &fixture.member(), &body, "database-file")
        .await
        .success(StatusCode::OK);
    assert_eq!(
        file_commit_state(&fixture).await,
        (before.0 + 1, before.1 + 1, before.2 + 1, before.3)
    );
    let ids = assert_file_commit_members(&fixture, before.0, 1).await;
    assert_eq!(reply.body["results"]["register"]["recordId"], ids[0]);
    let content: Vec<u8> = fixture.database.admin.query_one(
        "SELECT content FROM registry_internal.registry_attachment_blobs WHERE backend_id = 'database'",
        &[],
    ).await.unwrap().get(0);
    assert_eq!(content, MEMBERSHIP_FILE);
    fixture.database.cleanup().await;
}

async fn freeze_membership_file_proposal(fixture: &Fixture, token: &str) -> Reply {
    let draft = action(
        &fixture.app,
        token,
        "propose-facility/proposals",
        MEMBER,
        json!({"organization":fixture.keys.allowed,"label":"proposed-file"}),
    )
    .await
    .success(StatusCode::CREATED);
    let id = draft.body["id"].as_str().unwrap();
    let upload_etag = draft.body["attachments"]["support"]["links"]["upload"]["ifMatch"]
        .as_str()
        .expect("the authorized draft exposes an upload precondition");
    let upload = Request::builder()
        .method(Method::PATCH)
        .uri(format!(
            "/v1/proposals/{id}/attachments/support?accessProfile={MEMBER}"
        ))
        .header("authorization", format!("Bearer {token}"))
        .header("idempotency-key", "upload-shared-membership-file")
        .header("if-match", upload_etag)
        .header("content-type", "text/plain")
        .body(Body::from(MEMBERSHIP_FILE))
        .unwrap();
    let (parts, body) = fixture
        .app
        .clone()
        .oneshot(upload)
        .await
        .unwrap()
        .into_parts();
    let bytes = to_bytes(body, 1024 * 1024).await.unwrap().to_vec();
    let uploaded = Reply {
        status: parts.status,
        headers: parts.headers,
        body: serde_json::from_slice(&bytes).unwrap(),
        bytes,
    }
    .success(StatusCode::OK);
    proposal_transition(&fixture.app, token, MEMBER, &uploaded, "submit", json!({}))
        .await
        .success(StatusCode::OK)
}

// Run this ordinary overlap against the repaired candidate. The barrier
// releases both requests at entry, with no coordination inside either path.
#[tokio::test]
async fn membership_file_action_and_apply_settle_with_one_shared_blob() {
    use std::sync::atomic::Ordering;

    let s3 = membership_s3(None).await;
    let fixture = Fixture::configured_with_isolation(
        Duration::from_secs(5),
        membership_file_project(true),
        vec![],
        "read committed",
        |service| service.with_attachment_storage(s3.storage.clone()),
    )
    .await;
    let token = fixture.member();
    let submitted = freeze_membership_file_proposal(&fixture, &token).await;
    let body = membership_file_body(&fixture.keys.second, "immediate-file");
    let before = file_commit_state(&fixture).await;
    let puts_before = s3.puts.load(Ordering::SeqCst);
    assert_eq!(puts_before, 1);

    let barrier = tokio::sync::Barrier::new(2);
    let (applied, invoked) = tokio::time::timeout(Duration::from_secs(12), async {
        tokio::join!(
            async {
                barrier.wait().await;
                proposal_apply_with_key(&fixture.app, &token, &submitted, "apply-shared-file").await
            },
            async {
                barrier.wait().await;
                membership_file_action(&fixture, &token, &body, "invoke-shared-file").await
            },
        )
    })
    .await
    .expect("both authorized requests settle");
    let applied = applied.success(StatusCode::OK);
    let invoked = invoked.success(StatusCode::OK);
    assert_eq!(applied.body["state"], "applied");
    let committed = (before.0 + 2, before.1 + 2, before.2 + 2, before.3 + 1);
    assert_eq!(file_commit_state(&fixture).await, committed);
    let ids = assert_file_commit_members(&fixture, before.0, 2).await;
    assert_ne!(ids[0], ids[1]);
    let immediate_id = invoked.body["results"]["register"]["recordId"]
        .as_str()
        .unwrap();
    assert!(ids.iter().any(|id| id == immediate_id));
    for id in ids {
        let result = request(
            &fixture.app,
            &token,
            Method::GET,
            &record(&id),
            MEMBER,
            Value::Null,
            None,
        )
        .await
        .success(StatusCode::OK);
        let label = if id == immediate_id {
            "immediate-file"
        } else {
            "proposed-file"
        };
        assert_eq!(result.body["data"]["domainData"]["label"], label);
    }
    let blobs: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_attachment_blobs",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(blobs, 1);
    assert_eq!(
        s3.puts.load(Ordering::SeqCst),
        puts_before + 1,
        "only the Action uploads bytes"
    );

    let apply_replay =
        proposal_apply_with_key(&fixture.app, &token, &submitted, "apply-shared-file")
            .await
            .success(StatusCode::OK);
    let action_replay = membership_file_action(&fixture, &token, &body, "invoke-shared-file")
        .await
        .success(StatusCode::OK);
    assert_eq!(apply_replay.bytes, applied.bytes);
    assert_eq!(action_replay.bytes, invoked.bytes);
    assert_eq!(file_commit_state(&fixture).await, committed);
    assert_eq!(s3.puts.load(Ordering::SeqCst), puts_before + 1);
    fixture.database.cleanup().await;
}

async fn proposal_fixture() -> Fixture {
    Fixture::configured_with_isolation(
        Duration::from_secs(10),
        membership_write_project::proposal_project(),
        Vec::new(),
        "read committed",
        |service| service,
    )
    .await
}

async fn proposal_submit(fixture: &Fixture, name: &str, input: Value) -> Reply {
    let token = fixture.member();
    let draft = action(
        &fixture.app,
        &token,
        &format!("{name}/proposals"),
        MEMBER,
        input,
    )
    .await
    .success(StatusCode::CREATED);
    proposal_transition(&fixture.app, &token, MEMBER, &draft, "submit", json!({}))
        .await
        .success(StatusCode::OK)
}

async fn proposal_transition(
    app: &axum::Router,
    token: &str,
    profile: &str,
    current: &Reply,
    transition: &str,
    body: Value,
) -> Reply {
    let id = current.body["id"].as_str().unwrap();
    request(
        app,
        token,
        Method::POST,
        &format!("/v1/proposals/{id}/{transition}"),
        profile,
        body,
        Some(current.etag()),
    )
    .await
}

async fn proposal_apply(app: &axum::Router, token: &str, submitted: &Reply) -> Reply {
    proposal_apply_with_key(app, token, submitted, &Uuid::new_v4().to_string()).await
}

async fn proposal_apply_with_key(
    app: &axum::Router,
    token: &str,
    submitted: &Reply,
    key: &str,
) -> Reply {
    request_with_key(
        app,
        token,
        Method::POST,
        &format!(
            "/v1/proposals/{}/apply",
            submitted.body["id"].as_str().unwrap()
        ),
        MEMBER,
        json!({
            "submissionVersion":submitted.body["submissionVersion"],
            "effectDigest":submitted.body["effectDigest"]
        }),
        Some(submitted.etag()),
        key,
    )
    .await
}

#[tokio::test]
async fn a_member_proposes_and_applies_in_their_key() {
    let fixture = proposal_fixture().await;
    let submitted = proposal_submit(
        &fixture,
        "propose-facility",
        json!({"organization":fixture.keys.allowed,"label":"proposed"}),
    )
    .await;
    let applied = proposal_apply(&fixture.app, &fixture.member(), &submitted)
        .await
        .success(StatusCode::OK);
    assert_eq!(applied.body["state"], "applied");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_removal_between_submit_and_apply_answers_precondition_failed() {
    let fixture = proposal_fixture().await;
    let submitted = proposal_submit(
        &fixture,
        "propose-facility",
        json!({"organization":fixture.keys.allowed,"label":"proposed"}),
    )
    .await;
    let steward = fixture.steward();
    let path = format!("/v1/records/memberships/{}", fixture.keys.membership);
    let current = request(
        &fixture.app,
        &steward,
        Method::GET,
        &path,
        MEMBERSHIP_WRITER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    request(
        &fixture.app,
        &steward,
        Method::PATCH,
        &path,
        MEMBERSHIP_WRITER,
        patch("active", false),
        Some(current.etag()),
    )
    .await
    .success(StatusCode::OK);
    let before = fixture.durable_state().await;
    let member = fixture.member();
    let production = proposal_apply(&fixture.app, &member, &submitted).await;
    production.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    let development = proposal_apply(&fixture.development, &member, &submitted).await;
    development.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    assert_eq!(
        production.normalized_bytes(),
        development.normalized_bytes()
    );
    assert_eq!(fixture.durable_state().await, before);
    let id = submitted.body["id"].as_str().unwrap();
    for (app, check) in [
        (&fixture.app, Value::Null),
        (&fixture.development, json!("membership")),
    ] {
        for path in [
            format!("/v1/proposals/{id}"),
            format!("/v1/proposals/{id}/submissions/1"),
        ] {
            let read = request(app, &member, Method::GET, &path, MEMBER, Value::Null, None).await;
            read.problem(StatusCode::NOT_FOUND, "resource.not-found");
            assert_eq!(read.body["failedCheck"], check);
        }
        let listed = request(
            app,
            &member,
            Method::GET,
            "/v1/proposals",
            MEMBER,
            Value::Null,
            None,
        )
        .await
        .success(StatusCode::OK);
        assert_eq!(listed.body["items"], json!([]));
    }
    let recorded = fixture.database.admin.query_one(
        "SELECT workflow_revision, blocked_reason FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
        &[&Uuid::parse_str(id).unwrap()],
    ).await.unwrap();
    assert_eq!(
        recorded.get::<_, i64>(0),
        submitted.body["revision"].as_i64().unwrap()
    );
    assert_eq!(recorded.get::<_, Option<String>>(1), None);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn proposal_membership_refusals_match_the_claim_boundary_answer() {
    let fixture = proposal_fixture().await;
    let visible = fixture
        .seed(Some(&fixture.keys.allowed), "proposal-visible")
        .await;
    let hidden = fixture
        .seed(Some(&fixture.keys.foreign), "proposal-hidden")
        .await;
    for app in [&fixture.app, &fixture.development] {
        let mut observed = Vec::new();
        for (profile, token) in [(MEMBER, fixture.member()), (CLAIMED, fixture.claimed())] {
            let moved = |facility: &Reply| {
                json!({
                    "facility":facility.record_id(),"organization":fixture.keys.second,
                })
            };
            let denied_start = action(
                app,
                &token,
                "propose-move/proposals",
                profile,
                moved(&hidden),
            )
            .await;
            let draft = action(
                app,
                &token,
                "propose-move/proposals",
                profile,
                moved(&visible),
            )
            .await
            .success(StatusCode::CREATED);
            let denied_edit = proposal_transition(
                app,
                &token,
                profile,
                &draft,
                "edit",
                json!({"input":moved(&hidden)}),
            )
            .await;
            let pending = action(
                app,
                &token,
                "propose-facility/proposals",
                profile,
                json!({"organization":fixture.keys.foreign,"label":"proposed-denied"}),
            )
            .await
            .success(StatusCode::CREATED);
            let before_create = fixture.durable_state().await;
            let denied_submit =
                proposal_transition(app, &token, profile, &pending, "submit", json!({})).await;
            assert_eq!(fixture.durable_state().await, before_create);
            let pending_move = action(
                app,
                &token,
                "propose-move/proposals",
                profile,
                json!({"facility":visible.record_id(),"organization":fixture.keys.foreign}),
            )
            .await
            .success(StatusCode::CREATED);
            let before_move = fixture.durable_state().await;
            let denied_move =
                proposal_transition(app, &token, profile, &pending_move, "submit", json!({})).await;
            assert_eq!(fixture.durable_state().await, before_move);
            let refusals = [denied_start, denied_edit, denied_submit, denied_move];
            for refusal in &refusals {
                refusal.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
            }
            observed.push(refusals);
        }
        for (membership, claim) in observed[0].iter().zip(&observed[1]) {
            membership.assert_same_problem(claim);
        }
    }
    fixture.database.cleanup().await;
}

async fn steward_removal(fixture: &Fixture, membership_id: &str) -> tokio::task::JoinHandle<Reply> {
    let path = format!("/v1/records/memberships/{membership_id}");
    let app = fixture.app.clone();
    let steward = fixture.steward();
    let current = request(
        &app,
        &steward,
        Method::GET,
        &path,
        MEMBERSHIP_WRITER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    tokio::spawn(async move {
        request(
            &app,
            &steward,
            Method::PATCH,
            &path,
            MEMBERSHIP_WRITER,
            patch("active", false),
            Some(current.etag()),
        )
        .await
    })
}

#[tokio::test]
async fn action_write_first_makes_the_removal_wait() {
    assert_action_or_proposal_write_first(false).await;
}

#[tokio::test]
async fn proposal_write_first_makes_the_removal_wait() {
    assert_action_or_proposal_write_first(true).await;
}

async fn assert_action_or_proposal_write_first(proposal: bool) {
    let fixture = proposal_fixture().await;
    let row = fixture.seed(Some(&fixture.keys.allowed), "open").await;
    let record_id = row.record_id();
    let submitted = if proposal {
        Some(
            proposal_submit(
                &fixture,
                "propose-move",
                json!({"facility":record_id,"organization":fixture.keys.second}),
            )
            .await,
        )
    } else {
        None
    };
    let (mut admin, connection) = fixture.database.connect_admin().await;
    let blocker = admin.transaction().await.unwrap();
    let blocker_pid = hold_row(&blocker, &table(&fixture, "facility"), &record_id).await;
    let app = fixture.app.clone();
    let token = fixture.member();
    let writer = tokio::spawn(async move {
        match submitted {
            Some(submitted) => proposal_apply(&app, &token, &submitted).await,
            None => {
                action(
                    &app,
                    &token,
                    "close-facility",
                    MEMBER,
                    json!({"facility":record_id}),
                )
                .await
            }
        }
    });
    let writer_pid = wait_for_blocker(&fixture.database, blocker_pid).await;
    let removal = steward_removal(&fixture, &fixture.keys.membership).await;
    wait_for_blocker(&fixture.database, writer_pid).await;
    blocker.commit().await.unwrap();
    writer.await.unwrap().success(StatusCode::OK);
    removal.await.unwrap().success(StatusCode::OK);
    connection.abort();
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn action_removal_first_refuses_the_write() {
    let fixture = Fixture::create(Duration::from_secs(10)).await;
    let row = fixture.seed(Some(&fixture.keys.allowed), "open").await;
    let app = fixture.app.clone();
    let member = fixture.member();
    after_steward_removal(&fixture, async move {
        action(
            &app,
            &member,
            "close-facility",
            MEMBER,
            json!({"facility":row.record_id()}),
        )
        .await
    })
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn proposal_removal_first_refuses_the_write() {
    let fixture = Fixture::configured(
        Duration::from_secs(10),
        membership_write_project::proposal_project(),
        Vec::new(),
        |service| service,
    )
    .await;
    let submitted = proposal_submit(
        &fixture,
        "propose-facility",
        json!({"organization":fixture.keys.allowed,"label":"pending-removal"}),
    )
    .await;
    let app = fixture.app.clone();
    let member = fixture.member();
    after_steward_removal(&fixture, async move {
        proposal_apply(&app, &member, &submitted).await
    })
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    fixture.database.cleanup().await;
}

async fn after_steward_removal(
    fixture: &Fixture,
    write: impl std::future::Future<Output = Reply> + Send + 'static,
) -> Reply {
    let (mut admin, connection) = fixture.database.connect_admin().await;
    let blocker = admin.transaction().await.unwrap();
    // The steward locks and updates the membership row before appending its
    // commit. Hold the journal head to keep that update open while the caller
    // reaches the membership lock.
    let blocker_pid: i32 = blocker.query_one(
        "SELECT pg_backend_pid() FROM registry_internal.registry_commit_head WHERE singleton FOR UPDATE",
        &[],
    ).await.unwrap().get(0);
    let removal = steward_removal(fixture, &fixture.keys.membership).await;
    let remover_pid = wait_for_blocker(&fixture.database, blocker_pid).await;
    let writer = tokio::spawn(write);
    wait_for_blocker(&fixture.database, remover_pid).await;
    blocker.commit().await.unwrap();
    removal.await.unwrap().success(StatusCode::OK);
    let reply = writer.await.unwrap();
    connection.abort();
    reply
}

#[tokio::test]
async fn proposal_apply_refuses_a_key_move_when_only_the_old_key_is_admitted() {
    let fixture = proposal_fixture().await;
    let row = fixture
        .seed(Some(&fixture.keys.allowed), "move-proposal")
        .await;
    let submitted = proposal_submit(
        &fixture,
        "propose-move",
        json!({"facility":row.record_id(),"organization":fixture.keys.second}),
    )
    .await;
    steward_removal(&fixture, &fixture.keys.second_membership)
        .await
        .await
        .unwrap()
        .success(StatusCode::OK);
    let before = fixture.durable_state().await;
    let member = fixture.member();
    let claim = mint(
        &fixture.idp,
        MEMBER,
        "records:claim",
        &[&fixture.keys.allowed],
    );
    let path = format!("/v1/proposals/{}", submitted.body["id"].as_str().unwrap());
    for (app, development) in [(&fixture.app, false), (&fixture.development, true)] {
        let claimed_view = request(app, &claim, Method::GET, &path, CLAIMED, Value::Null, None)
            .await
            .success(StatusCode::OK);
        let membership = proposal_apply(app, &member, &submitted).await;
        let twin = proposal_transition(
            app,
            &claim,
            CLAIMED,
            &claimed_view,
            "apply",
            json!({
                "submissionVersion":submitted.body["submissionVersion"],
                "effectDigest":submitted.body["effectDigest"],
            }),
        )
        .await;
        membership.problem(StatusCode::FORBIDDEN, "write.outside-boundary");
        twin.problem(StatusCode::FORBIDDEN, "write.outside-boundary");
        if development {
            assert_eq!(membership.body["failedCheck"], "membership");
            assert_eq!(twin.body["failedCheck"], "row-boundary");
            membership.assert_same_problem_except_check(&twin);
        } else {
            membership.assert_same_problem(&twin);
        }
    }
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

const RETIRING_ACTIONS: [&str; 2] = [
    "register-and-retire-membership",
    "retire-membership-and-register",
];

/// The write fixture with both membership-retiring Actions as Proposals. The
/// maintainer reads their targets only through its Proposal grant, never
/// through a Record grant.
fn retiring_proposal_project() -> Value {
    let mut project = membership_write_project::project();
    for id in RETIRING_ACTIONS {
        let action = &mut project["actions"][id];
        action["execution"] = json!({"mode":"proposal","proposal":{
            "review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"operator-erase"}
        }});
    }
    let permissions = &mut project["accessProfiles"]["maintainer"]["permissions"];
    let mut proposals = Vec::new();
    for action in permissions["actions"].as_array_mut().unwrap() {
        let id = action["action"].as_str().unwrap();
        if !RETIRING_ACTIONS.contains(&id) {
            continue;
        }
        proposals.push(json!({"action":id,"operations":["get","submit","apply"],
            "party":"owner","targets":action["targets"]}));
        action["operations"] = json!(["start"]);
        action.as_object_mut().unwrap().remove("results");
    }
    permissions["proposals"] = json!(proposals);
    project
}

const GUARDED_ACTION: &str = "retire-membership-and-register";

/// One Proposal Action guarding three Records. Submit reads them by Record
/// type, so the facility comes first, the membership second and the
/// organization last. The maintainer holds only the Proposal grant and reads
/// memberships in its own name. `maintainer-reader` can also read them.
fn three_guard_proposal_project() -> Value {
    let mut project = retiring_proposal_project();
    let action = &mut project["actions"][GUARDED_ACTION];
    action["inputs"].as_array_mut().unwrap().push(json!({
        "id":"related","type":"reference","target":"facility","required":true,
        "classification":"internal"
    }));
    for effect in action["plan"]["effects"].as_array_mut().unwrap() {
        if effect["id"] == "register" {
            effect["set"]["related"] = json!({"fromInput":"related"});
        }
    }
    action["commitGuards"]["targets"] = json!([
        {"input":"organization","when":{"field":"name","equals":"allowed"}},
        {"input":"membership","when":{"field":"active","equals":true}},
        {"input":"related","when":{"field":"label","equals":"open"}}
    ]);
    let own = json!([{"field":"principal","claim":"sub","operator":"equals"}]);
    let maintainer = &mut project["accessProfiles"]["maintainer"];
    for kind in ["actions", "proposals"] {
        for grant in maintainer["permissions"][kind].as_array_mut().unwrap() {
            for target in grant["targets"].as_array_mut().unwrap() {
                if target["recordType"] == "membership" {
                    target["rowBoundaries"] = own.clone();
                }
            }
        }
    }
    let mut reader = maintainer.clone();
    reader["permissions"]["records"] = json!([{
        "recordType":"membership","operations":["get"],"rowBoundaries":own,
        "readableFields":["organization","principal","active"]
    }]);
    project["accessProfiles"]["maintainer-reader"] = reader;
    // The steward reads each Record it changes for the revision to change from.
    for grant in project["accessProfiles"]["steward"]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
    {
        let operations = grant["operations"].as_array_mut().unwrap();
        for needed in ["get", "patch"] {
            if !operations.iter().any(|operation| operation == needed) {
                operations.push(json!(needed));
            }
        }
    }
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!("maintainer-reader"));
    project
}

async fn steward_change(fixture: &Fixture, path: &str, method: Method, body: Value) {
    let steward = fixture.steward();
    let current = request(
        &fixture.app,
        &steward,
        Method::GET,
        path,
        MEMBERSHIP_WRITER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    request(
        &fixture.app,
        &steward,
        method,
        path,
        MEMBERSHIP_WRITER,
        body,
        Some(current.etag()),
    )
    .await
    .success(StatusCode::OK);
}

#[tokio::test]
async fn proposal_guard_reads_its_own_record_wherever_it_falls_in_the_read_order() {
    let fixture = Fixture::configured(
        Duration::from_secs(10),
        three_guard_proposal_project(),
        Vec::new(),
        |service| service,
    )
    .await;
    let token = mint(&fixture.idp, MEMBER, "records:retire", &[]);
    let related = fixture
        .seed(Some(&fixture.keys.allowed), "open")
        .await
        .record_id();
    // The caller stays a member of `allowed` throughout, so its boundary on
    // the new facility holds and only the guards can refuse.
    let membership = format!("/v1/records/memberships/{}", fixture.keys.second_membership);
    let start = async |profile: &str, membership: &str| {
        action(
            &fixture.app,
            &token,
            &format!("{GUARDED_ACTION}/proposals"),
            profile,
            json!({"organization":fixture.keys.allowed,"membership":membership,
                "related":related,"label":"guarded"}),
        )
        .await
    };
    let draft = async |profile: &str| {
        start(profile, &fixture.keys.second_membership)
            .await
            .success(StatusCode::CREATED)
    };
    let submit = async |profile: &str, draft: &Reply| {
        proposal_transition(&fixture.app, &token, profile, draft, "submit", json!({})).await
    };
    let availability = async || {
        let observed = request(
            &fixture.app,
            &token,
            Method::GET,
            &membership,
            "maintainer-reader&include=actions",
            Value::Null,
            None,
        )
        .await
        .success(StatusCode::OK);
        observed.body["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["action"] == GUARDED_ACTION)
            .expect("the Action is offered on its guarded Record")["availability"]
            .clone()
    };

    for profile in ["maintainer", "maintainer-reader"] {
        submit(profile, &draft(profile).await)
            .await
            .success(StatusCode::OK);
    }
    let dry_run = availability().await;
    // The guard on the membership passes. The two on other Records were not read.
    assert_eq!(dry_run["available"], Value::Null, "{dry_run}");
    assert_eq!(dry_run["reason"], "dry-run", "{dry_run}");
    assert_eq!(dry_run["checked"], json!(["authority"]), "{dry_run}");
    assert_eq!(dry_run["notChecked"]["guards"], "dry-run", "{dry_run}");

    let mut refusals = Vec::new();
    for (path, field, failing, passing) in [
        (record(&related), "label", json!("closed"), json!("open")),
        (membership.clone(), "active", json!(false), json!(true)),
        (
            format!("/v1/records/organizations/{}", fixture.keys.allowed),
            "name",
            json!("renamed"),
            json!("allowed"),
        ),
    ] {
        steward_change(&fixture, &path, Method::PATCH, patch(field, failing)).await;
        let refused = submit("maintainer", &draft("maintainer").await).await;
        refused.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
        refusals.push(refused);
        if field == "active" {
            let dry_run = availability().await;
            assert_eq!(dry_run["available"], false, "{dry_run}");
            assert_eq!(dry_run["reason"], "guard-not-satisfied", "{dry_run}");
        }
        steward_change(&fixture, &path, Method::PATCH, patch(field, passing)).await;
        submit("maintainer", &draft("maintainer").await)
            .await
            .success(StatusCode::OK);
    }

    // A target the caller can no longer see, a target that is gone and a
    // failed guard are one answer, headers and body.
    let (unseen, gone) = (draft("maintainer").await, draft("maintainer").await);
    steward_change(
        &fixture,
        &membership,
        Method::PATCH,
        patch("principal", "someone-else"),
    )
    .await;
    refusals.push(submit("maintainer", &unseen).await);
    let start_unseen = start("maintainer", &fixture.keys.second_membership).await;
    let start_absent = start("maintainer", &Uuid::new_v4().to_string()).await;
    start_unseen.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    start_unseen.assert_same_problem(&start_absent);
    steward_change(&fixture, &membership, Method::DELETE, Value::Null).await;
    refusals.push(submit("maintainer", &gone).await);
    // Exactly the reply every unmet precondition gets, with nothing about the
    // guard or the target that caused it.
    assert_eq!(
        refusals[0].golden()["body"],
        json!({
            "type": "https://id.registrystack.org/problems/registry-breg/precondition/failed",
            "title": "Precondition Failed",
            "status": 412,
            "detail": "The mutation precondition failed.",
            "code": "precondition.failed",
            "traceId": "00000000000000000000000000000000"
        })
    );
    for refused in &refusals[1..] {
        refused.assert_same_problem(&refusals[0]);
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn proposal_cannot_invalidate_its_own_membership_proof() {
    let fixture = Fixture::configured(
        Duration::from_secs(10),
        retiring_proposal_project(),
        Vec::new(),
        |service| service,
    )
    .await;
    let maintainer = mint(&fixture.idp, MEMBER, "records:retire", &[]);
    for id in RETIRING_ACTIONS {
        let draft = action(
            &fixture.app, &maintainer, &format!("{id}/proposals"), "maintainer",
            json!({"organization":fixture.keys.allowed,"membership":fixture.keys.membership,"label":"proposal-rollback"}),
        ).await.success(StatusCode::CREATED);
        let submitted = proposal_transition(
            &fixture.app,
            &maintainer,
            "maintainer",
            &draft,
            "submit",
            json!({}),
        )
        .await
        .success(StatusCode::OK);
        let before = fixture.durable_state().await;
        let markers = fixture.proposal_markers(&submitted).await;
        proposal_transition(&fixture.app, &maintainer, "maintainer", &submitted, "apply", json!({
            "submissionVersion":submitted.body["submissionVersion"],"effectDigest":submitted.body["effectDigest"]
        })).await.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
        assert_eq!(fixture.durable_state().await, before);
        assert_eq!(fixture.proposal_markers(&submitted).await, markers);
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn automatic_worker_keeps_system_authority_and_human_apply_has_a_source_lock() {
    let mut project = membership_write_project::proposal_project();
    project["actions"]["propose-facility"]["execution"]["proposal"]["application"] =
        json!({"mode":"automatic","maximumAttempts":3});
    let targets =
        project["accessProfiles"]["member"]["permissions"]["proposals"][0]["targets"].clone();
    project["accessProfiles"]["human-recovery"] = json!({
        "principalClaim":"sub","actorKind":"human","requiredScopes":["proposal:recover"],
        "permissions":{"proposals":[{"action":"propose-facility","operations":["apply"],
            "party":"owner","targets":targets}]}
    });
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!("human-recovery"));
    let fixture = Fixture::configured(Duration::from_secs(10), project, Vec::new(), |service| {
        service
    })
    .await;
    let source = &fixture.registry.entities()["membership"].physical_table;
    assert!(fixture
        .database
        .admin
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_policies
         WHERE schemaname='registry_data' AND tablename=$1 AND cmd='UPDATE'
         AND qual LIKE '%membership_lock_%' AND qual LIKE '%human-recovery%')",
            &[source],
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    let submitted = proposal_submit(
        &fixture,
        "propose-facility",
        json!({"organization":fixture.keys.allowed,"label":"system-application"}),
    )
    .await;
    steward_removal(&fixture, &fixture.keys.membership)
        .await
        .await
        .unwrap()
        .success(StatusCode::OK);
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let id = Uuid::parse_str(submitted.body["id"].as_str().unwrap()).unwrap();
    let state: String = fixture
        .database
        .admin
        .query_one(
            "SELECT state FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(state, "applied");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn proposal_apply_rechecks_the_locked_key_of_an_unconditioned_link() {
    let mut project = membership_write_project::proposal_project();
    let immediate = project["actions"]["register-facility"].clone();
    let proposal = &mut project["actions"]["propose-facility"];
    proposal["inputs"] = immediate["inputs"].clone();
    proposal["plan"] = immediate["plan"].clone();
    for profile in ["member", "claimed"] {
        project["accessProfiles"][profile]["permissions"]["proposals"][0]["readableInputs"]
            .as_array_mut()
            .unwrap()
            .push(json!("related"));
    }
    let fixture = Fixture::configured(Duration::from_secs(10), project, Vec::new(), |service| {
        service
    })
    .await;
    let row = fixture
        .seed(Some(&fixture.keys.allowed), "link-target")
        .await;
    let linked = Uuid::parse_str(&row.record_id()).unwrap();
    let submitted = proposal_submit(
        &fixture,
        "propose-facility",
        json!({
            "organization":fixture.keys.allowed,"related":linked,"label":"link-application"
        }),
    )
    .await;
    let markers = fixture.proposal_markers(&submitted).await;
    let (mut target_owner, connection) = fixture.database.connect_admin().await;
    let moving = target_owner.transaction().await.unwrap();
    let organization =
        &fixture.registry.entities()["facility"].fields["organization"].physical_name;
    let blocker: i32 = moving
        .query_one(
            &format!(
                "UPDATE {} SET \"{organization}\"=$1,record_revision=record_revision+1
            WHERE record_id=$2 RETURNING pg_backend_pid()",
                table(&fixture, "facility")
            ),
            &[&Uuid::parse_str(&fixture.keys.second).unwrap(), &linked],
        )
        .await
        .unwrap()
        .get(0);
    let app = fixture.app.clone();
    let member = fixture.member();
    let apply = tokio::spawn(async move {
        let reply = proposal_apply(&app, &member, &submitted).await;
        (submitted, reply)
    });
    wait_for_blocker(&fixture.database, blocker).await;
    moving.commit().await.unwrap();
    let (submitted, reply) = apply.await.unwrap();
    reply.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    assert_eq!(fixture.proposal_markers(&submitted).await, markers);
    // A fresh Apply can admit the unconditioned Link under its current key.
    proposal_apply(&fixture.app, &fixture.member(), &submitted)
        .await
        .success(StatusCode::OK);
    connection.abort();
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn proposal_candidate_admission_precedes_all_effect_groups() {
    let mut project = membership_write_project::proposal_project();
    project["actions"]["propose-move"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"initial","type":"reference","target":"organization","required":true,
            "classification":"internal"
        }));
    for profile in [MEMBER, CLAIMED] {
        project["accessProfiles"][profile]["permissions"]["proposals"][1]["readableInputs"]
            .as_array_mut()
            .unwrap()
            .push(json!("initial"));
    }
    project["actions"]["propose-move"]["plan"]["effects"]
        .as_array_mut()
        .unwrap()
        .insert(
            0,
            json!({
                "id":"first","target":{"recordType":"facility"},"operation":"create",
                "set":{"organization":{"fromInput":"initial"},"label":{"value":"reserved-label"}}
            }),
        );
    let fixture = Fixture::configured(Duration::from_secs(10), project, Vec::new(), |service| {
        service
    })
    .await;
    let row = fixture
        .seed(Some(&fixture.keys.allowed), "movable-base")
        .await;
    let submitted = proposal_submit(&fixture, "propose-move", json!({
        "facility":row.record_id(),"organization":fixture.keys.second,"initial":fixture.keys.allowed
    })).await;
    fixture
        .seed(Some(&fixture.keys.allowed), "reserved-label")
        .await;
    steward_removal(&fixture, &fixture.keys.second_membership)
        .await
        .await
        .unwrap()
        .success(StatusCode::OK);
    let markers = fixture.proposal_markers(&submitted).await;
    let before = fixture.durable_state().await;
    proposal_apply(&fixture.app, &fixture.member(), &submitted)
        .await
        .problem(StatusCode::FORBIDDEN, "write.outside-boundary");
    assert_eq!(fixture.proposal_markers(&submitted).await, markers);
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn proposal_guard_reason_requires_current_target_disclosure() {
    let mut project = membership_write_project::proposal_project();
    project["actions"]["propose-move"]["commitGuards"]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "input":"facility","when":{"field":"label","equals":"open"},"reason":"facility-not-open"
        }));
    let fixture = Fixture::configured(Duration::from_secs(10), project, Vec::new(), |service| {
        service
    })
    .await;
    let row = fixture.seed(Some(&fixture.keys.allowed), "closed").await;
    let member = fixture.member();
    let draft = action(
        &fixture.app,
        &member,
        "propose-move/proposals",
        MEMBER,
        json!({
            "facility":row.record_id(),"organization":fixture.keys.second
        }),
    )
    .await
    .success(StatusCode::CREATED);
    let admitted =
        proposal_transition(&fixture.app, &member, MEMBER, &draft, "submit", json!({})).await;
    assert_eq!(admitted.body["guardReason"], "facility-not-open");
    steward_removal(&fixture, &fixture.keys.membership)
        .await
        .await
        .unwrap()
        .success(StatusCode::OK);
    proposal_transition(
        &fixture.development,
        &member,
        MEMBER,
        &draft,
        "submit",
        json!({}),
    )
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn proposal_target_revision_change_keeps_the_rebase_recovery() {
    let fixture = proposal_fixture().await;
    let row = fixture
        .seed(Some(&fixture.keys.allowed), "revision-base")
        .await;
    let submitted = proposal_submit(
        &fixture,
        "propose-move",
        json!({
            "facility":row.record_id(),"organization":fixture.keys.second
        }),
    )
    .await;
    request(
        &fixture.app,
        &fixture.steward(),
        Method::PATCH,
        &record(&row.record_id()),
        MEMBERSHIP_WRITER,
        patch("label", "revised-base"),
        Some(row.etag()),
    )
    .await
    .success(StatusCode::OK);
    let before = fixture.durable_state().await;
    proposal_apply(&fixture.app, &fixture.member(), &submitted)
        .await
        .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    assert_eq!(fixture.durable_state().await, before);
    assert_eq!(
        fixture.proposal_markers(&submitted).await.1.as_deref(),
        Some("application-rebase")
    );
    fixture.database.cleanup().await;
}

/// Runs the named test of this module in a process of its own. True in that
/// process. False in the calling one, once the other has passed.
fn in_own_process(test: &str) -> bool {
    const CHILD: &str = "BREG_TEST_MEMBERSHIP_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let outcome = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("membership_write_journeys::{test}")])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&outcome.stdout);
    assert!(
        outcome.status.success() && stdout.contains("1 passed; 0 failed"),
        "{stdout}"
    );
    false
}

#[tokio::test]
async fn membership_diagnostics_count_only_observed_denials() {
    use registry_breg::metrics::{metrics_app, Metrics};
    use registry_platform_testing::CapturedDiagnosticLogs;
    use std::collections::BTreeMap;
    use tracing::instrument::WithSubscriber;

    // The request counters and log budgets are process-wide. Observe exact
    // deltas in one test process with no other requests using the recorder.
    if !in_own_process("membership_diagnostics_count_only_observed_denials") {
        return;
    }

    async fn counts() -> BTreeMap<String, u64> {
        let response = metrics_app(
            Arc::new(Metrics::without_pool_for_test()),
            Posture::Production,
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
            .filter_map(|line| {
                let sample = line.strip_prefix("breg_request_refusals_total{check=\"")?;
                let (label, value) = sample.split_once("\"} ").unwrap();
                Some((label.to_owned(), value.parse().unwrap()))
            })
            .collect()
    }

    let fixture = proposal_fixture().await;
    let outside = fixture
        .seed(Some(&fixture.keys.foreign), "outside-member-signal")
        .await
        .record_id();
    let submitted = proposal_submit(
        &fixture,
        "propose-facility",
        json!({"organization":fixture.keys.second,"label":"member-signal-value"}),
    )
    .await;
    proposal_submit(
        &fixture,
        "propose-facility",
        json!({"organization":fixture.keys.second,"label":"second-member-signal"}),
    )
    .await;
    steward_removal(&fixture, &fixture.keys.second_membership)
        .await
        .await
        .unwrap()
        .success(StatusCode::OK);
    let member = fixture.member();
    let target = format!("{RECORDS}/{outside}");
    let proposal_id = submitted.body["id"].as_str().unwrap();
    let proposal = format!("/v1/proposals/{proposal_id}");
    let apply = format!("{proposal}/apply");
    for (method, path, profile, body, status, code, check) in [
        (
            Method::POST,
            RECORDS,
            MEMBER,
            json!({"data":{"organization":fixture.keys.foreign,"label":"member-signal-value"}}),
            StatusCode::FORBIDDEN,
            "write.outside-boundary",
            Some("membership"),
        ),
        (
            Method::POST,
            "/v1/actions/close-facility/availability",
            "observer",
            json!({"targetInput":"facility","input":{"facility":outside}}),
            StatusCode::NOT_FOUND,
            "resource.not-found",
            Some("membership"),
        ),
        (
            Method::POST,
            "/v1/actions/register-facility",
            MEMBER,
            json!({"input":{"organization":fixture.keys.foreign,"label":"member-signal-value"}}),
            StatusCode::PRECONDITION_FAILED,
            "precondition.failed",
            Some("membership"),
        ),
        (
            Method::GET,
            target.as_str(),
            MEMBER,
            Value::Null,
            StatusCode::NOT_FOUND,
            "resource.not-found",
            Some("visibility"),
        ),
        (
            Method::POST,
            "/v1/actions/close-facility",
            MEMBER,
            json!({"input":{"facility":outside}}),
            StatusCode::PRECONDITION_FAILED,
            "precondition.failed",
            None,
        ),
        (
            Method::GET,
            proposal.as_str(),
            MEMBER,
            Value::Null,
            StatusCode::NOT_FOUND,
            "resource.not-found",
            Some("membership"),
        ),
        (
            Method::GET,
            "/v1/proposals",
            MEMBER,
            Value::Null,
            StatusCode::OK,
            "",
            None,
        ),
        (
            Method::POST,
            apply.as_str(),
            MEMBER,
            json!({
                "submissionVersion":submitted.body["submissionVersion"],
                "effectDigest":submitted.body["effectDigest"],
            }),
            StatusCode::PRECONDITION_FAILED,
            "precondition.failed",
            Some("membership"),
        ),
    ] {
        let before = counts().await;
        let capture = CapturedDiagnosticLogs::default();
        let etag = (path == apply).then_some(submitted.etag());
        let reply = request(&fixture.app, &member, method, path, profile, body, etag)
            .with_subscriber(capture.subscriber())
            .await;
        let trace = reply.body["traceId"].as_str().map(str::to_owned);
        if status == StatusCode::OK {
            assert_eq!(reply.success(status).body, json!({"items":[]}));
        } else {
            reply.problem(status, code);
        }
        let changed: BTreeMap<_, _> = counts()
            .await
            .into_iter()
            .filter_map(|(label, value)| {
                let delta = value - before[&label];
                (delta > 0).then_some((label, delta))
            })
            .collect();
        let expected = check
            .into_iter()
            .map(|label| (label.to_owned(), 1))
            .collect();
        assert_eq!(changed, expected, "{path}");
        let logs = capture.text();
        for value in [
            outside.as_str(),
            fixture.keys.foreign.as_str(),
            fixture.keys.second.as_str(),
            proposal_id,
            "member-signal-value",
            "second-member-signal",
        ] {
            assert!(
                !logs.contains(value),
                "{path}: a compared value reached the logs"
            );
        }
        let checks: Vec<_> = logs
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|event| event["fields"]["message"] == "request refused")
            .map(|event| {
                assert!(event["fields"]["trace_id"].as_str() == trace.as_deref());
                event["fields"]["failed_check"].as_str().unwrap().to_owned()
            })
            .collect();
        assert_eq!(
            checks,
            check.into_iter().map(str::to_owned).collect::<Vec<_>>(),
            "{path}"
        );
    }
    fixture.database.cleanup().await;
}

// ---- Organisation steward ----
//
// A steward manages who belongs to the organisations a live stewardship record
// names for them, through two bounded Actions, and nothing else.

const ORGANISATION_STEWARD: &str = "organisation-steward";
const STEWARD_OF_ALLOWED: &str = "steward-of-allowed";

async fn steward_fixture() -> Fixture {
    Fixture::configured(
        Duration::from_secs(2),
        membership_write_project::steward_project(),
        Vec::new(),
        |service| service,
    )
    .await
}

impl Fixture {
    fn organisation_steward(&self, principal: &str) -> String {
        mint(&self.idp, principal, "stewardship:manage", &[])
    }

    /// The registrar names `principal` a steward of `organization`.
    async fn stewardship(&self, organization: &str, principal: &str) -> Reply {
        request(
            &self.app,
            &self.steward(),
            Method::POST,
            "/v1/records/stewardships",
            MEMBERSHIP_WRITER,
            json!({"data":{"organization":organization,"principal":principal,"active":true}}),
            None,
        )
        .await
        .success(StatusCode::CREATED)
    }
}

async fn appoint(fixture: &Fixture, token: &str, organization: &str, principal: &str) -> Reply {
    action(
        &fixture.app,
        token,
        "appoint-member",
        ORGANISATION_STEWARD,
        json!({"organization":organization,"principal":principal}),
    )
    .await
}

async fn remove(fixture: &Fixture, token: &str, membership: &str) -> Reply {
    action(
        &fixture.app,
        token,
        "remove-member",
        ORGANISATION_STEWARD,
        json!({"membership":membership}),
    )
    .await
}

/// A refusal for a record the caller does not reach must look like the
/// answer for a record that does not exist.
fn assert_concealed(outside: &Reply, missing: &Reply) {
    assert!(outside.status.is_client_error(), "{}", outside.body);
    assert_eq!(
        (outside.status, &outside.body["code"]),
        (missing.status, &missing.body["code"]),
        "outside: {}\nmissing: {}",
        outside.body,
        missing.body
    );
}

async fn facilities_seen_by(fixture: &Fixture, principal: &str) -> String {
    request(
        &fixture.app,
        &mint(&fixture.idp, principal, "", &[]),
        Method::GET,
        RECORDS,
        MEMBER,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK)
    .body
    .to_string()
}

#[tokio::test]
async fn a_steward_appoints_and_removes_members_only_in_their_organisation() {
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    fixture
        .seed(Some(&fixture.keys.allowed), "steward-facility")
        .await;

    let appointed = appoint(
        &fixture,
        &steward,
        &fixture.keys.allowed,
        "appointed-member",
    )
    .await
    .success(StatusCode::OK);
    let membership = appointed.body["results"]["membership"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(facilities_seen_by(&fixture, "appointed-member")
        .await
        .contains("steward-facility"));

    remove(&fixture, &steward, &membership)
        .await
        .success(StatusCode::OK);
    assert!(!facilities_seen_by(&fixture, "appointed-member")
        .await
        .contains("steward-facility"));

    let missing = Uuid::new_v4().to_string();
    assert_concealed(
        &appoint(&fixture, &steward, &fixture.keys.foreign, "outsider").await,
        &appoint(&fixture, &steward, &missing, "outsider").await,
    );
    assert_concealed(
        &remove(&fixture, &steward, &fixture.keys.second_membership).await,
        &remove(&fixture, &steward, &missing).await,
    );
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_deactivated_steward_is_refused_on_the_next_request() {
    let fixture = steward_fixture().await;
    let stewardship = fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    appoint(&fixture, &steward, &fixture.keys.allowed, "first-member")
        .await
        .success(StatusCode::OK);

    request(
        &fixture.app,
        &fixture.steward(),
        Method::PATCH,
        &format!("/v1/records/stewardships/{}", stewardship.record_id()),
        MEMBERSHIP_WRITER,
        patch("active", false),
        Some(stewardship.etag()),
    )
    .await
    .success(StatusCode::OK);

    assert_concealed(
        &appoint(&fixture, &steward, &fixture.keys.allowed, "late-member").await,
        &appoint(
            &fixture,
            &steward,
            &Uuid::new_v4().to_string(),
            "late-member",
        )
        .await,
    );
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_steward_writes_members_only_through_the_two_actions() {
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    for (path, data) in [
        (
            "/v1/records/memberships",
            json!({"organization":fixture.keys.allowed,"principal":"direct","active":true}),
        ),
        (
            "/v1/records/stewardships",
            json!({"organization":fixture.keys.allowed,"principal":"self-promoted","active":true}),
        ),
    ] {
        request(
            &fixture.app,
            &steward,
            Method::POST,
            path,
            ORGANISATION_STEWARD,
            json!({"data":data}),
            None,
        )
        .await
        .problem(StatusCode::FORBIDDEN, "profile.not-authorized");
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_member_read_still_works_beside_the_steward_policy_on_membership() {
    // The nested probe: the member's facility read evaluates the membership
    // source, which now carries the steward's own membership policy.
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    fixture
        .seed(Some(&fixture.keys.allowed), "member-visible")
        .await;
    fixture
        .seed(Some(&fixture.keys.foreign), "member-hidden")
        .await;
    let seen = facilities_seen_by(&fixture, MEMBER).await;
    assert!(seen.contains("member-visible"), "{seen}");
    assert!(!seen.contains("member-hidden"), "{seen}");

    let members = request(
        &fixture.app,
        &fixture.organisation_steward(STEWARD_OF_ALLOWED),
        Method::GET,
        "/v1/records/memberships",
        ORGANISATION_STEWARD,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK)
    .body
    .to_string();
    assert!(members.contains(&fixture.keys.allowed), "{members}");
    assert!(!members.contains(&fixture.keys.second), "{members}");
    // The member's own facility read is unchanged after the steward's read.
    assert_eq!(facilities_seen_by(&fixture, MEMBER).await, seen);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_steward_of_two_organisations_reaches_both_and_no_third() {
    let fixture = steward_fixture().await;
    for organization in [&fixture.keys.allowed, &fixture.keys.second] {
        fixture.stewardship(organization, STEWARD_OF_ALLOWED).await;
    }
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    for organization in [&fixture.keys.allowed, &fixture.keys.second] {
        appoint(&fixture, &steward, organization, "shared-member")
            .await
            .success(StatusCode::OK);
    }
    assert_concealed(
        &appoint(&fixture, &steward, &fixture.keys.foreign, "shared-member").await,
        &appoint(
            &fixture,
            &steward,
            &Uuid::new_v4().to_string(),
            "shared-member",
        )
        .await,
    );
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_steward_reads_their_organisation_by_its_identifier_and_no_other() {
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    let read = |id: String| {
        let steward = steward.clone();
        let app = fixture.app.clone();
        async move {
            request(
                &app,
                &steward,
                Method::GET,
                &format!("/v1/records/organizations/{id}"),
                ORGANISATION_STEWARD,
                Value::Null,
                None,
            )
            .await
        }
    };
    read(fixture.keys.allowed.clone())
        .await
        .success(StatusCode::OK);
    let outside = read(fixture.keys.foreign.clone()).await;
    assert_eq!(outside.status, StatusCode::NOT_FOUND, "{}", outside.body);
    assert_concealed(&outside, &read(Uuid::new_v4().to_string()).await);
    fixture.database.cleanup().await;
}

/// A principal's answers on every path a membership probe guards: a facility
/// read and list, a direct create and patch, and an Action on a facility
/// target. A list answers with the number of rows it returned.
async fn member_answers(
    fixture: &Fixture,
    principal: &str,
    open: &str,
    etag: &str,
) -> Vec<(StatusCode, Value)> {
    let token = mint(&fixture.idp, principal, "", &[]);
    let read = request(
        &fixture.app,
        &token,
        Method::GET,
        &record(open),
        MEMBER,
        Value::Null,
        None,
    )
    .await;
    let create = request(
        &fixture.app,
        &token,
        Method::POST,
        RECORDS,
        MEMBER,
        json!({"data":{"organization":fixture.keys.allowed,"label":format!("{principal}-create")}}),
        None,
    )
    .await;
    let list = request(
        &fixture.app,
        &token,
        Method::GET,
        RECORDS,
        MEMBER,
        Value::Null,
        None,
    )
    .await;
    let listed = (
        list.status,
        json!(list.body["items"].as_array().map(Vec::len)),
    );
    let patched = request(
        &fixture.app,
        &token,
        Method::PATCH,
        &record(open),
        MEMBER,
        patch("label", "open"),
        Some(etag),
    )
    .await;
    let close = action(
        &fixture.app,
        &token,
        "close-facility",
        MEMBER,
        json!({"facility":open}),
    )
    .await;
    let mut answers = [read, create, patched, close]
        .into_iter()
        .map(|reply| (reply.status, reply.body["code"].clone()))
        .collect::<Vec<_>>();
    answers.push(listed);
    answers
}

#[tokio::test]
async fn a_removed_member_gets_a_strangers_answer_on_every_membership_path() {
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    let seeded = fixture.seed(Some(&fixture.keys.allowed), "open").await;
    let open = seeded.record_id();
    let etag = seeded.etag().to_owned();
    let membership = appoint(&fixture, &steward, &fixture.keys.allowed, "removed-member")
        .await
        .success(StatusCode::OK)
        .body["results"]["membership"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    let member = member_answers(&fixture, "removed-member", &open, &etag).await;
    assert_eq!(member[0].0, StatusCode::OK, "{member:?}");
    assert_eq!(member[1].0, StatusCode::CREATED, "{member:?}");
    assert_eq!(member[4], (StatusCode::OK, json!(2)), "{member:?}");

    remove(&fixture, &steward, &membership)
        .await
        .success(StatusCode::OK);
    let stranger = member_answers(&fixture, "never-a-member", &open, &etag).await;
    // A stranger is refused on every write and read, and lists no rows.
    assert!(
        stranger[..4]
            .iter()
            .all(|(status, _)| status.is_client_error()),
        "{stranger:?}"
    );
    assert_eq!(stranger[4], (StatusCode::OK, json!(0)), "{stranger:?}");
    assert_eq!(
        member_answers(&fixture, "removed-member", &open, &etag).await,
        stranger
    );
    // The nested probe: the steward's membership read runs the stewardship
    // probe inside the same policies, and the removed member stays out.
    let members = request(
        &fixture.app,
        &steward,
        Method::GET,
        "/v1/records/memberships",
        ORGANISATION_STEWARD,
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    assert!(members.body.to_string().contains("removed-member"));
    assert_eq!(
        member_answers(&fixture, "removed-member", &open, &etag).await,
        stranger
    );
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn removing_an_inactive_member_is_refused_by_the_commit_guard() {
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    let membership = appoint(&fixture, &steward, &fixture.keys.allowed, "twice-removed")
        .await
        .success(StatusCode::OK)
        .body["results"]["membership"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    remove(&fixture, &steward, &membership)
        .await
        .success(StatusCode::OK);
    let before = fixture.durable_state().await;
    // The guard, not a membership refusal: only a guard names its reason.
    let again = remove(&fixture, &steward, &membership).await;
    again.problem(StatusCode::PRECONDITION_FAILED, "action.guard-failed");
    assert_eq!(again.body["guardReason"], "membership-inactive");
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn one_live_appointment_per_person_and_reappointment_creates_a_new_row() {
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    fixture
        .seed(Some(&fixture.keys.allowed), "reappointed-facility")
        .await;
    let first = appoint(&fixture, &steward, &fixture.keys.allowed, "reappointed")
        .await
        .success(StatusCode::OK)
        .body["results"]["membership"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = fixture.durable_state().await;
    let duplicate = appoint(&fixture, &steward, &fixture.keys.allowed, "reappointed").await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT, "{}", duplicate.body);
    assert_eq!(fixture.durable_state().await, before);

    remove(&fixture, &steward, &first)
        .await
        .success(StatusCode::OK);
    assert!(!facilities_seen_by(&fixture, "reappointed")
        .await
        .contains("reappointed-facility"));
    let second = appoint(&fixture, &steward, &fixture.keys.allowed, "reappointed")
        .await
        .success(StatusCode::OK)
        .body["results"]["membership"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(first, second);
    assert!(facilities_seen_by(&fixture, "reappointed")
        .await
        .contains("reappointed-facility"));
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_steward_cannot_reactivate_or_change_any_stewardship_or_membership_directly() {
    let fixture = steward_fixture().await;
    let stewardship = fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    let membership = appoint(&fixture, &steward, &fixture.keys.allowed, "kept-member")
        .await
        .success(StatusCode::OK)
        .body["results"]["membership"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    // The registrar deactivates the stewardship. The steward cannot restore
    // it, nor change its own or any member row, by a direct write.
    let deactivated = request(
        &fixture.app,
        &fixture.steward(),
        Method::PATCH,
        &format!("/v1/records/stewardships/{}", stewardship.record_id()),
        MEMBERSHIP_WRITER,
        patch("active", false),
        Some(stewardship.etag()),
    )
    .await
    .success(StatusCode::OK);
    let before = fixture.durable_state().await;
    for (path, etag) in [
        (
            format!("/v1/records/stewardships/{}", stewardship.record_id()),
            deactivated.etag().to_owned(),
        ),
        (
            format!("/v1/records/memberships/{membership}"),
            "\"any\"".to_owned(),
        ),
    ] {
        for (method, body) in [
            (Method::PATCH, patch("active", true)),
            (Method::PATCH, patch("principal", STEWARD_OF_ALLOWED)),
            (Method::DELETE, Value::Null),
        ] {
            request(
                &fixture.app,
                &steward,
                method,
                &path,
                ORGANISATION_STEWARD,
                body,
                Some(&etag),
            )
            .await
            .problem(StatusCode::FORBIDDEN, "profile.not-authorized");
        }
    }
    // remove-member takes only a membership: a stewardship identifier is
    // concealed like a missing one.
    assert_concealed(
        &remove(&fixture, &steward, &stewardship.record_id()).await,
        &remove(&fixture, &steward, &Uuid::new_v4().to_string()).await,
    );
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn every_membership_helper_restores_the_probe_marker_beside_the_steward_policy() {
    // `membership` is now both a probe source and bounded by `stewardship`,
    // so its probes can run inside another probe. Each generated helper,
    // called directly under each profile, must answer and hand back the
    // caller's marker unchanged.
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let helpers = fixture
        .registry
        .ddl()
        .functions
        .iter()
        .filter(|function| function.name.starts_with("membership_"))
        .map(|function| function.name.clone())
        .collect::<Vec<_>>();
    assert!(helpers.len() >= 4, "{helpers:?}");
    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let allowed = Uuid::parse_str(&fixture.keys.allowed).unwrap();
    for (profile, principal) in [(MEMBER, MEMBER), (ORGANISATION_STEWARD, STEWARD_OF_ALLOWED)] {
        let tx = client.transaction().await.unwrap();
        let role = registry_breg::postgres::policy_role_name(
            &fixture.database.runtime_role,
            registry_breg::generated_ddl::PolicyRoleKind::Record,
            profile,
        );
        tx.query_one(
            "SELECT set_config('registry.access_profile', $1, true),
                    set_config('registry.principal', $2, true),
                    set_config('registry.membership_probe', 'prior-marker', true),
                    pg_catalog.set_config('role', $3, true)",
            &[&profile, &principal, &role.as_str()],
        )
        .await
        .unwrap();
        let mut granted = 0;
        for helper in &helpers {
            tx.batch_execute("SAVEPOINT membership_helper_call")
                .await
                .unwrap();
            let result: Result<bool, tokio_postgres::Error> =
                if helper.starts_with("membership_parties_") {
                    tx.query(
                        &format!("SELECT party FROM registry_context.\"{helper}\"()"),
                        &[],
                    )
                    .await
                    .map(|rows| !rows.is_empty())
                } else if helper.starts_with("membership_lock_") {
                    tx.query_opt(
                        &format!("SELECT record_id FROM registry_context.\"{helper}\"($1) LIMIT 1"),
                        &[&allowed],
                    )
                    .await
                    .map(|row| row.is_some())
                } else {
                    tx.query_one(
                        &format!("SELECT registry_context.\"{helper}\"($1)"),
                        &[&allowed],
                    )
                    .await
                    .map(|row| row.get(0))
                };
            let answer = match result {
                Ok(value) => {
                    tx.batch_execute("RELEASE SAVEPOINT membership_helper_call")
                        .await
                        .unwrap();
                    value
                }
                Err(error) => {
                    tx.batch_execute("ROLLBACK TO SAVEPOINT membership_helper_call; RELEASE SAVEPOINT membership_helper_call")
                        .await
                        .unwrap();
                    assert_eq!(
                        error.code(),
                        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE),
                        "{helper} under {profile}: {error}"
                    );
                    false
                }
            };
            granted += usize::from(answer);
            let marker: String = tx
                .query_one("SELECT current_setting('registry.membership_probe')", &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(marker, "prior-marker", "{helper} under {profile}");
        }
        // Each profile reaches the allowed organisation through its own
        // source, and only through helpers guarded for that profile.
        assert!(granted >= 1, "{profile} reached nothing");
        tx.rollback().await.unwrap();
    }

    // After a helper fails, the caller's marker is in place again: a lock
    // helper in a read-only transaction errors, and rolling back to the
    // caller's savepoint discards the failed statement's settings. This shows
    // what a caller sees after the failure. It cannot tell the helper's own
    // restore from PostgreSQL's rollback of the failed statement.
    let lock = helpers
        .iter()
        .find(|helper| helper.starts_with("membership_lock_"))
        .expect("the steward's Actions lock their source");
    let locker: String = fixture
        .database
        .admin
        .query_one(
            "SELECT role::text FROM unnest($1::text[]) AS role
              WHERE pg_catalog.has_function_privilege(
                        role, (SELECT oid FROM pg_catalog.pg_proc WHERE proname = $2), 'EXECUTE')
              LIMIT 1",
            &[
                &registry_breg::postgres::list_derived_policy_roles(
                    &fixture.database.admin,
                    &fixture.database.runtime_role,
                )
                .await
                .unwrap(),
                lock,
            ],
        )
        .await
        .expect("one policy role may call the locking helper")
        .get(0);
    let tx = client.transaction().await.unwrap();
    tx.batch_execute(&format!(
        "SET TRANSACTION READ ONLY;
         SET LOCAL ROLE \"{locker}\";
         SELECT set_config('registry.membership_probe', 'prior-marker', true);
         SAVEPOINT probe",
    ))
    .await
    .unwrap();
    let refused = tx
        .query_one(
            &format!("SELECT registry_context.\"{lock}\"($1)"),
            &[&allowed],
        )
        .await
        .expect_err("a locking helper cannot run read-only");
    assert_eq!(
        refused.code(),
        Some(&tokio_postgres::error::SqlState::READ_ONLY_SQL_TRANSACTION),
        "{refused}"
    );
    tx.batch_execute("ROLLBACK TO SAVEPOINT probe")
        .await
        .unwrap();
    let marker: String = tx
        .query_one("SELECT current_setting('registry.membership_probe')", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(marker, "prior-marker");
    tx.rollback().await.unwrap();

    // With the stewardship deactivated, no helper grants the steward
    // anything, nested or not.
    let stewardship = &fixture.registry.entities()["stewardship"];
    fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.\"{}\" SET \"{}\" = false",
                stewardship.physical_table, stewardship.fields["active"].physical_name
            ),
            &[],
        )
        .await
        .unwrap();
    let tx = client.transaction().await.unwrap();
    tx.query_one(
        "SELECT set_config('registry.access_profile', $1, true),
                set_config('registry.principal', $2, true)",
        &[&ORGANISATION_STEWARD, &STEWARD_OF_ALLOWED],
    )
    .await
    .unwrap();
    tx.batch_execute(&fixture.database.set_policy_role(
        registry_breg::generated_ddl::PolicyRoleKind::Record,
        ORGANISATION_STEWARD,
    ))
    .await
    .unwrap();
    // The steward's role may call its own helpers only.
    let callable: Vec<String> = tx
        .query(
            "SELECT proname::text FROM pg_catalog.pg_proc
              WHERE proname = ANY($1::text[])
                AND pg_catalog.has_function_privilege(current_user, oid, 'EXECUTE')",
            &[&helpers],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert!(!callable.is_empty(), "the steward's role calls no helper");
    for helper in &callable {
        let answer: bool = if helper.starts_with("membership_parties_") {
            !tx.query(
                &format!("SELECT party FROM registry_context.\"{helper}\"()"),
                &[],
            )
            .await
            .unwrap()
            .is_empty()
        } else if helper.starts_with("membership_lock_") {
            tx.query_opt(
                &format!("SELECT record_id FROM registry_context.\"{helper}\"($1) LIMIT 1"),
                &[&allowed],
            )
            .await
            .unwrap()
            .is_some()
        } else {
            tx.query_one(
                &format!("SELECT registry_context.\"{helper}\"($1)"),
                &[&allowed],
            )
            .await
            .unwrap()
            .get(0)
        };
        assert!(!answer, "{helper} granted through an inactive stewardship");
    }
    tx.rollback().await.unwrap();
    drop(client);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_removed_member_cannot_replay_a_stored_record_write_or_batch() {
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let member = fixture.member();
    let create = json!({"data":{"organization":fixture.keys.allowed,"label":"replayed-create"}});
    let batch = json!({"items":[
        {"operation":"create","data":{"organization":fixture.keys.allowed,"label":"replayed-batch"}}
    ]});
    let send = |path: String, body: Value, key: &'static str| {
        let app = fixture.app.clone();
        let member = member.clone();
        async move {
            request_with_key(&app, &member, Method::POST, &path, MEMBER, body, None, key).await
        }
    };
    let created = send(RECORDS.to_owned(), create.clone(), "replay-create")
        .await
        .success(StatusCode::CREATED);
    send(format!("{RECORDS}:batch"), batch.clone(), "replay-batch")
        .await
        .success(StatusCode::OK);
    // While the membership holds, a replay returns the stored answer.
    let replay = send(RECORDS.to_owned(), create.clone(), "replay-create")
        .await
        .success(StatusCode::CREATED);
    assert_eq!(
        replay.body["data"]["recordId"],
        created.body["data"]["recordId"]
    );

    steward_removal(&fixture, &fixture.keys.membership)
        .await
        .await
        .unwrap()
        .success(StatusCode::OK);
    let before = fixture.durable_state().await;
    for (path, body, key) in [
        (RECORDS.to_owned(), create, "replay-create"),
        (format!("{RECORDS}:batch"), batch, "replay-batch"),
    ] {
        send(path, body, key)
            .await
            .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    }
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

/// A create-only profile next to the claim-bounded writer, under the same
/// row boundary.
fn claimed_intake_project() -> Value {
    let mut project = membership_write_project::project();
    let mut intake = project["accessProfiles"][CLAIMED].clone();
    intake["requiredScopes"] = json!(["records:intake"]);
    intake["permissions"]
        .as_object_mut()
        .unwrap()
        .retain(|kind, _| kind == "records");
    let facility = &mut intake["permissions"]["records"][0];
    facility["operations"] = json!(["create"]);
    facility["writableFields"] = json!(["organization", "label"]);
    facility["readableFields"] = json!(["organization", "label"]);
    project["accessProfiles"]["intake"] = intake;
    project
}

#[tokio::test]
async fn a_stored_record_write_replays_only_while_the_record_is_inside_the_row_boundary() {
    use registry_platform_testing::CapturedDiagnosticLogs;
    use tracing::instrument::WithSubscriber;

    // The log budget of a failed check is process-wide.
    if !in_own_process(
        "a_stored_record_write_replays_only_while_the_record_is_inside_the_row_boundary",
    ) {
        return;
    }
    let fixture = Fixture::configured(
        Duration::from_secs(2),
        claimed_intake_project(),
        Vec::new(),
        |service| service,
    )
    .await;
    let claimed = fixture.claimed();
    let intake = mint(
        &fixture.idp,
        MEMBER,
        "records:intake",
        &[&fixture.keys.allowed],
    );
    let steward = fixture.steward();
    let create = |label: &str| json!({"data":{"organization":fixture.keys.allowed,"label":label}});
    let batch_path = format!("{RECORDS}:batch");
    let writes = [
        (
            &claimed,
            CLAIMED,
            RECORDS,
            create("claimed-create"),
            "boundary-create",
        ),
        (
            &claimed,
            CLAIMED,
            batch_path.as_str(),
            json!({"items":[{"operation":"create","data":create("claimed-batch")["data"]}]}),
            "boundary-batch",
        ),
        (
            &intake,
            "intake",
            RECORDS,
            create("intake-create"),
            "boundary-intake",
        ),
        // The steward reaches every facility.
        (
            &steward,
            MEMBERSHIP_WRITER,
            RECORDS,
            create("steward-create"),
            "boundary-steward",
        ),
    ];
    let mut stored = Vec::new();
    for (token, profile, path, body, key) in &writes {
        let send = || {
            request_with_key(
                &fixture.app,
                token,
                Method::POST,
                path,
                profile,
                body.clone(),
                None,
                key,
            )
        };
        let first = send().await;
        assert!(first.status.is_success(), "{key}: {}", first.body);
        let replay = send().await.success(first.status);
        assert_eq!(replay.body, first.body, "{key}");
        stored.push(first);
    }
    let entity = &fixture.registry.entities()["facility"];
    let rows = fixture
        .database
        .admin
        .query(
            &format!(
                "SELECT record_id::text, \"{}\"::text FROM registry_data.\"{}\"
                  WHERE \"{}\" LIKE '%-create' OR \"{}\" = 'claimed-batch'",
                entity.fields["label"].physical_name,
                entity.physical_table,
                entity.fields["label"].physical_name,
                entity.fields["label"].physical_name,
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), writes.len());
    for row in rows {
        let path = record(&row.get::<_, String>(0));
        let current = request(
            &fixture.app,
            &steward,
            Method::GET,
            &path,
            MEMBERSHIP_WRITER,
            Value::Null,
            None,
        )
        .await
        .success(StatusCode::OK);
        request(
            &fixture.app,
            &steward,
            Method::PATCH,
            &path,
            MEMBERSHIP_WRITER,
            patch("organization", fixture.keys.foreign.as_str()),
            Some(current.etag()),
        )
        .await
        .success(StatusCode::OK);
    }
    let before = fixture.durable_state().await;
    for ((token, profile, path, body, key), first) in writes.iter().zip(&stored) {
        let capture = CapturedDiagnosticLogs::default();
        let replay = request_with_key(
            &fixture.app,
            token,
            Method::POST,
            path,
            profile,
            body.clone(),
            None,
            key,
        )
        .with_subscriber(capture.subscriber())
        .await;
        let checks: Vec<_> = capture
            .text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|event| event["fields"]["message"] == "request refused")
            .map(|event| event["fields"]["failed_check"].clone())
            .collect();
        if *profile == MEMBERSHIP_WRITER {
            assert_eq!(replay.success(first.status).body, first.body);
            assert!(checks.is_empty(), "{key}: {checks:?}");
        } else {
            // Only the operator's log names the check.
            replay.problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
            assert_eq!(checks, ["row-boundary"], "{key}");
        }
    }
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn appoint_member_availability_answers_for_the_stewards_own_organisation() {
    // The organisation target is bounded by its own identifier. Availability
    // reads it like any target: available for an organisation the steward
    // stewards, concealed like a missing one otherwise.
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    let path = "/v1/actions/appoint-member/availability";
    let ask = |organization: String| {
        let app = fixture.app.clone();
        let steward = steward.clone();
        async move {
            request(
                &app,
                &steward,
                Method::POST,
                path,
                ORGANISATION_STEWARD,
                json!({"targetInput":"organization",
                       "input":{"organization":organization,"principal":"candidate"}}),
                None,
            )
            .await
        }
    };
    let own = ask(fixture.keys.allowed.clone())
        .await
        .success(StatusCode::OK);
    assert_eq!(own.body["availability"]["available"], true, "{}", own.body);
    let outside = ask(fixture.keys.foreign.clone()).await;
    assert!(outside.status.is_client_error(), "{}", outside.body);
    outside.assert_same_problem(&ask(Uuid::new_v4().to_string()).await);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn two_concurrent_appointments_of_one_person_leave_one_live_row() {
    let fixture = steward_fixture().await;
    fixture
        .stewardship(&fixture.keys.allowed, STEWARD_OF_ALLOWED)
        .await;
    let steward = fixture.organisation_steward(STEWARD_OF_ALLOWED);
    let (first, second) = tokio::join!(
        appoint(&fixture, &steward, &fixture.keys.allowed, "raced-member"),
        appoint(&fixture, &steward, &fixture.keys.allowed, "raced-member"),
    );
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{} {}",
        first.body,
        second.body
    );
    let membership = &fixture.registry.entities()["membership"];
    let live: i64 = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT count(*) FROM registry_data.\"{}\" WHERE \"{}\" = $1 AND \"{}\" IS TRUE AND record_lifecycle = 'active'",
                membership.physical_table,
                membership.fields["principal"].physical_name,
                membership.fields["active"].physical_name,
            ),
            &[&"raced-member"],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(live, 1);
    fixture.database.cleanup().await;
}

/// A member's stored tombstone of one facility, and the replay that resends
/// it with the same key.
async fn tombstone_with_key(
    fixture: &Fixture,
    label: &str,
    key: &'static str,
) -> (String, String, Reply) {
    let member = fixture.member();
    let created = request(
        &fixture.app,
        &member,
        Method::POST,
        RECORDS,
        MEMBER,
        json!({"data":{"organization":fixture.keys.allowed,"label":label}}),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    let path = record(&created.record_id());
    let first = request_with_key(
        &fixture.app,
        &member,
        Method::DELETE,
        &path,
        MEMBER,
        Value::Null,
        Some(created.etag()),
        key,
    )
    .await;
    (path, created.etag().to_owned(), first)
}

#[tokio::test]
async fn a_current_member_replays_a_stored_tombstone_and_batch_patch() {
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let member = fixture.member();
    let (path, etag, first) =
        tombstone_with_key(&fixture, "replayed-tombstone", "tombstone-key").await;
    let first = first.success(StatusCode::OK);
    let replay = request_with_key(
        &fixture.app,
        &member,
        Method::DELETE,
        &path,
        MEMBER,
        Value::Null,
        Some(&etag),
        "tombstone-key",
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(replay.body, first.body);

    // Batch carries creates and patches; a tombstone is not a Batch item.
    let row = request(
        &fixture.app,
        &member,
        Method::POST,
        RECORDS,
        MEMBER,
        json!({"data":{"organization":fixture.keys.allowed,"label":"batch-patch"}}),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    let batch = json!({"items":[{"operation":"patch","recordId":row.record_id(),"ifMatch":row.etag(),
        "patch":[{"op":"replace","path":"/data/label","value":"batch-patched"}]}]});
    let stored = request_with_key(
        &fixture.app,
        &member,
        Method::POST,
        &format!("{RECORDS}:batch"),
        MEMBER,
        batch.clone(),
        None,
        "batch-tombstone-key",
    )
    .await
    .success(StatusCode::OK);
    let replay = request_with_key(
        &fixture.app,
        &member,
        Method::POST,
        &format!("{RECORDS}:batch"),
        MEMBER,
        batch,
        None,
        "batch-tombstone-key",
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(replay.body, stored.body);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_tombstone_replay_rechecks_the_stored_key_and_fails_closed_without_it() {
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let member = fixture.member();
    let (path, etag, first) =
        tombstone_with_key(&fixture, "removed-tombstone", "removed-key").await;
    first.success(StatusCode::OK);
    let (erased_path, erased_etag, erased) =
        tombstone_with_key(&fixture, "erased-tombstone", "erased-key").await;
    erased.success(StatusCode::OK);
    // Without the stored key, the replay cannot be rechecked and is refused.
    let erased_id = erased_path.rsplit('/').next().unwrap().to_owned();
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_revisions SET snapshot = NULL, erased_at = now() WHERE record_id = $1::uuid",
            &[&Uuid::parse_str(&erased_id).unwrap()],
        )
        .await
        .unwrap();
    request_with_key(
        &fixture.app,
        &member,
        Method::DELETE,
        &erased_path,
        MEMBER,
        Value::Null,
        Some(&erased_etag),
        "erased-key",
    )
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    // A member removed since the tombstone gets the refusal a fresh request
    // would, not the stored answer.
    steward_removal(&fixture, &fixture.keys.membership)
        .await
        .await
        .unwrap()
        .success(StatusCode::OK);
    request_with_key(
        &fixture.app,
        &member,
        Method::DELETE,
        &path,
        MEMBER,
        Value::Null,
        Some(&etag),
        "removed-key",
    )
    .await
    .problem(StatusCode::PRECONDITION_FAILED, "precondition.failed");
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_current_member_replays_a_stored_patch_and_a_create_only_create() {
    let mut project = membership_write_project::project();
    // A profile that may only create, so it reads no rows back.
    project["accessProfiles"]["creator"] = json!({
        "principalClaim":"sub","actorKind":"human","requiredScopes":"unrestricted",
        "permissions":{"records":[{
            "recordType":"facility","operations":["create"],
            "rowBoundaries":[{"field":"organization","membership":"membership"}],
            "readableFields":["organization","label"],"writableFields":["organization","label"]
        },{
            "recordType":"organization","operations":["get"],"readableFields":["name"],
            "rowBoundaries":[{"field":"id","membership":"membership"}]
        }]}
    });
    project["recordTypes"]["membership"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .push(json!("creator"));
    let fixture =
        Fixture::configured(Duration::from_secs(2), project, vec![], |service| service).await;
    let member = fixture.member();
    let row = request(
        &fixture.app,
        &member,
        Method::POST,
        RECORDS,
        MEMBER,
        json!({"data":{"organization":fixture.keys.allowed,"label":"patch-replay"}}),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    let path = record(&row.record_id());
    let send_patch = || {
        request_with_key(
            &fixture.app,
            &member,
            Method::PATCH,
            &path,
            MEMBER,
            patch("label", "patched-once"),
            Some(row.etag()),
            "patch-replay-key",
        )
    };
    let stored = send_patch().await;
    assert_eq!(
        stored.status,
        StatusCode::OK,
        "first patch: {}",
        stored.body
    );
    let replayed = send_patch().await;
    assert_eq!(
        replayed.status,
        StatusCode::OK,
        "patch replay: {}",
        replayed.body
    );
    assert_eq!(replayed.body, stored.body);

    let create = json!({"data":{"organization":fixture.keys.allowed,"label":"create-only"}});
    let send_create = || {
        request_with_key(
            &fixture.app,
            &member,
            Method::POST,
            RECORDS,
            "creator",
            create.clone(),
            None,
            "create-only-key",
        )
    };
    let stored = send_create().await;
    assert_eq!(
        stored.status,
        StatusCode::CREATED,
        "first create: {}",
        stored.body
    );
    let replayed = send_create().await;
    assert_eq!(
        replayed.status,
        StatusCode::CREATED,
        "create replay: {}",
        replayed.body
    );
    assert_eq!(replayed.body, stored.body);
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_direct_write_names_only_records_the_writer_can_read() {
    // `related` names another facility. The member reads facilities of its
    // own organisations only, so naming one elsewhere answers as naming a
    // missing or tombstoned one does.
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let member = fixture.member();
    let own = fixture
        .seed(Some(&fixture.keys.allowed), "own-related")
        .await;
    let foreign = fixture
        .seed(Some(&fixture.keys.foreign), "foreign-related")
        .await;
    let gone = request(
        &fixture.app,
        &member,
        Method::POST,
        RECORDS,
        MEMBER,
        json!({"data":{"organization":fixture.keys.allowed,"label":"gone-related"}}),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    request(
        &fixture.app,
        &member,
        Method::DELETE,
        &record(&gone.record_id()),
        MEMBER,
        Value::Null,
        Some(gone.etag()),
    )
    .await
    .success(StatusCode::OK);
    let create = |label: &str, related: String| {
        let app = fixture.app.clone();
        let member = member.clone();
        let body =
            json!({"data":{"organization":fixture.keys.allowed,"label":label,"related":related}});
        async move { request(&app, &member, Method::POST, RECORDS, MEMBER, body, None).await }
    };
    create("names-own", own.record_id())
        .await
        .success(StatusCode::CREATED);
    let row = create("patched", own.record_id())
        .await
        .success(StatusCode::CREATED);
    let before = fixture.durable_state().await;
    let unreachable = create("names-foreign", foreign.record_id()).await;
    unreachable.problem(StatusCode::CONFLICT, "mutation.conflict");
    unreachable.assert_same_problem(&create("names-missing", Uuid::new_v4().to_string()).await);
    unreachable.assert_same_problem(&create("names-tombstoned", gone.record_id()).await);
    // A patch that sets the reference is checked the same way, and a Batch
    // item is refused with the whole batch.
    request(
        &fixture.app,
        &member,
        Method::PATCH,
        &record(&row.record_id()),
        MEMBER,
        patch("related", foreign.record_id().as_str()),
        Some(row.etag()),
    )
    .await
    .assert_same_problem(&unreachable);
    request(
        &fixture.app,
        &member,
        Method::POST,
        &format!("{RECORDS}:batch"),
        MEMBER,
        json!({"items":[
            {"operation":"create","data":{"organization":fixture.keys.allowed,"label":"batch-own","related":own.record_id()}},
            {"operation":"create","data":{"organization":fixture.keys.allowed,"label":"batch-foreign","related":foreign.record_id()}}
        ]}),
        None,
    )
    .await
    .problem(StatusCode::CONFLICT, "mutation.conflict");
    assert_eq!(
        fixture.durable_state().await,
        before,
        "refused writes leave nothing behind"
    );
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_batch_answers_an_unreachable_reference_before_its_later_items() {
    // Each item's references are checked at that item, as a missing or
    // tombstoned reference fails at its own row. A later refusing item then
    // cannot tell the three apart.
    let fixture = Fixture::create(Duration::from_secs(2)).await;
    let member = fixture.member();
    let foreign = fixture
        .seed(Some(&fixture.keys.foreign), "foreign-related")
        .await;
    let own = fixture
        .seed(Some(&fixture.keys.allowed), "own-related")
        .await;
    let gone = request(
        &fixture.app,
        &member,
        Method::POST,
        RECORDS,
        MEMBER,
        json!({"data":{"organization":fixture.keys.allowed,"label":"gone-related"}}),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    request(
        &fixture.app,
        &member,
        Method::DELETE,
        &record(&gone.record_id()),
        MEMBER,
        Value::Null,
        Some(gone.etag()),
    )
    .await
    .success(StatusCode::OK);
    let before = fixture.durable_state().await;
    let batch = |probe: String| {
        let app = fixture.app.clone();
        let member = member.clone();
        let body = json!({"items":[
            {"operation":"create","data":{"organization":fixture.keys.allowed,"label":"probe","related":probe}},
            {"operation":"create","data":{"organization":fixture.keys.foreign,"label":"second-item-refused"}}
        ]});
        async move {
            request(
                &app,
                &member,
                Method::POST,
                &format!("{RECORDS}:batch"),
                MEMBER,
                body,
                None,
            )
            .await
        }
    };
    let missing = batch(Uuid::new_v4().to_string()).await;
    missing.problem(StatusCode::CONFLICT, "mutation.conflict");
    missing.assert_same_problem(&batch(gone.record_id()).await);
    missing.assert_same_problem(&batch(foreign.record_id()).await);
    // A readable reference passes, so the second item's refusal answers.
    batch(own.record_id())
        .await
        .problem(StatusCode::FORBIDDEN, "write.outside-boundary");
    assert_eq!(fixture.durable_state().await, before);
    fixture.database.cleanup().await;
}

/// The membership write project with `partner`, a facility reference to an
/// organisation, and organisations the steward may tombstone. The member
/// reads organisations only where it is a member; the claim-bounded writer
/// reads any.
fn partner_project() -> Value {
    let mut project = membership_write_project::project();
    project["recordTypes"]["organization"]["tombstone"] = json!(true);
    project["recordTypes"]["facility"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"partner","type":"reference","target":"organization","classification":"internal"}));
    for profile in [MEMBER, "claimed"] {
        for grant in project["accessProfiles"][profile]["permissions"]["records"]
            .as_array_mut()
            .unwrap()
        {
            if grant["recordType"] == "facility" {
                for list in ["readableFields", "writableFields"] {
                    grant[list].as_array_mut().unwrap().push(json!("partner"));
                }
            }
        }
    }
    for grant in project["accessProfiles"][MEMBERSHIP_WRITER]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
    {
        if grant["recordType"] == "organization" {
            grant["operations"]
                .as_array_mut()
                .unwrap()
                .push(json!("tombstone"));
        }
    }
    project
}

#[tokio::test]
async fn a_direct_write_names_only_records_of_another_type_the_writer_can_read() {
    let fixture = Fixture::configured(
        Duration::from_secs(2),
        partner_project(),
        Vec::new(),
        |service| service,
    )
    .await;
    let member = fixture.member();
    let steward = fixture.steward();
    let gone = request(
        &fixture.app,
        &steward,
        Method::POST,
        "/v1/records/organizations",
        MEMBERSHIP_WRITER,
        json!({"data":{"name":"gone","owner":MEMBER}}),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    request(
        &fixture.app,
        &steward,
        Method::DELETE,
        &format!("/v1/records/organizations/{}", gone.record_id()),
        MEMBERSHIP_WRITER,
        Value::Null,
        Some(gone.etag()),
    )
    .await
    .success(StatusCode::OK);
    let create = |label: &str, partner: &str| {
        let app = fixture.app.clone();
        let member = member.clone();
        let body =
            json!({"data":{"organization":fixture.keys.allowed,"label":label,"partner":partner}});
        async move { request(&app, &member, Method::POST, RECORDS, MEMBER, body, None).await }
    };
    create("names-second", &fixture.keys.second)
        .await
        .success(StatusCode::CREATED);
    let row = create("patched", &fixture.keys.allowed)
        .await
        .success(StatusCode::CREATED);
    let before = fixture.durable_state().await;
    // The member writes facilities of `allowed` and is no member of `foreign`.
    let unreachable = create("names-foreign", &fixture.keys.foreign).await;
    unreachable.problem(StatusCode::CONFLICT, "mutation.conflict");
    unreachable.assert_same_problem(&create("names-missing", &Uuid::new_v4().to_string()).await);
    unreachable.assert_same_problem(&create("names-tombstoned", &gone.record_id()).await);
    request(
        &fixture.app,
        &member,
        Method::PATCH,
        &record(&row.record_id()),
        MEMBER,
        patch("partner", fixture.keys.foreign.as_str()),
        Some(row.etag()),
    )
    .await
    .assert_same_problem(&unreachable);
    request(
        &fixture.app,
        &member,
        Method::POST,
        &format!("{RECORDS}:batch"),
        MEMBER,
        json!({"items":[
            {"operation":"create","data":{"organization":fixture.keys.allowed,"label":"batch-own","partner":fixture.keys.allowed}},
            {"operation":"create","data":{"organization":fixture.keys.allowed,"label":"batch-foreign","partner":fixture.keys.foreign}}
        ]}),
        None,
    )
    .await
    .assert_same_problem(&unreachable);
    assert_eq!(
        fixture.durable_state().await,
        before,
        "refused writes leave nothing behind"
    );
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_reference_type_the_caller_cannot_read_answers_as_missing_and_logs_why() {
    // The member's organisation read is bounded by a claim its token lacks, so
    // it can read no organisation. A write naming one answers as a missing
    // record does, and the log names the Record type and profile, never the
    // record.
    let mut project = partner_project();
    for grant in project["accessProfiles"][MEMBER]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
    {
        if grant["recordType"] == "organization" {
            grant["rowBoundaries"] =
                json!([{"field":"id","claim":"partner_organizations","operator":"in"}]);
        }
    }
    let fixture = Fixture::configured(Duration::from_secs(2), project, Vec::new(), |service| {
        service
    })
    .await;
    let member = fixture.member();
    let logs = Logs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(logs.clone())
        .finish();
    let label = "names-unreadable-type";
    let reply = tracing::instrument::WithSubscriber::with_subscriber(
        request(
            &fixture.app,
            &member,
            Method::POST,
            RECORDS,
            MEMBER,
            json!({"data":{"organization":fixture.keys.allowed,"label":label,"partner":fixture.keys.allowed}}),
            None,
        ),
        subscriber,
    )
    .await;
    reply.problem(StatusCode::CONFLICT, "mutation.conflict");
    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let line = output
        .lines()
        .find(|line| line.contains("reference-target-unauthorized"))
        .unwrap_or_else(|| panic!("the refusal is logged: {output}"));
    assert!(line.contains("\"record_type\":\"organization\""), "{line}");
    assert!(line.contains("\"access_profile\":\"member\""), "{line}");
    for value in [fixture.keys.allowed.as_str(), label] {
        assert!(
            !output.contains(value),
            "the log carries no record values: {output}"
        );
    }
    fixture.database.cleanup().await;
}

#[tokio::test]
async fn a_reference_grant_names_records_in_reach_and_reads_none() {
    // The member's organisation grant only lets its writes name the
    // organisations it is a member of. Its row reach still decides which
    // records a write may name, and no GET answers under it.
    let mut project = partner_project();
    for grant in project["accessProfiles"][MEMBER]["permissions"]["records"]
        .as_array_mut()
        .unwrap()
    {
        if grant["recordType"] == "organization" {
            grant["operations"] = json!(["reference"]);
            grant["readableFields"] = json!([]);
        }
    }
    let fixture = Fixture::configured(Duration::from_secs(2), project, Vec::new(), |service| {
        service
    })
    .await;
    // The database boundary must also refuse an ordinary read under the
    // profile, independently of the GET route's refusal.
    let pool = fixture.database.runtime_config.build_pool().unwrap();
    let mut client = pool.get_for_test().await.unwrap();
    let claims = registry_breg::postgres::ClaimContext::for_compiled(
        &fixture.registry,
        "organization",
        Some(MEMBER.to_owned()),
        MEMBER,
        None,
        Vec::new(),
    )
    .unwrap();
    let transaction = registry_breg::postgres::begin_record_transaction_as_role_for_test(
        &mut client,
        RegistryLockKey::derive(PACKAGE).unwrap(),
        Duration::from_secs(2),
        &fixture.identity,
        &claims,
    )
    .await
    .unwrap();
    let table = &fixture.registry.entities()["organization"].physical_table;
    let row = transaction
        .transaction_for_test()
        .query_one(
            &format!("SELECT count(*), current_user::text FROM registry_data.\"{table}\""),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        row.get::<_, i64>(0),
        0,
        "ordinary queries must have no reference-only reach"
    );
    // The writes below succeed under this profile, so its reach is not empty.
    assert_eq!(
        row.get::<_, String>(1),
        registry_breg::postgres::policy_role_name(
            &fixture.database.runtime_role,
            registry_breg::generated_ddl::PolicyRoleKind::Record,
            MEMBER,
        )
        .as_str(),
        "the read ran under the profile's own policy role"
    );
    transaction.commit().await.unwrap();
    drop(client);
    drop(pool);
    let member = fixture.member();
    let create = |label: &str, partner: &str| {
        let app = fixture.app.clone();
        let member = member.clone();
        let body =
            json!({"data":{"organization":fixture.keys.allowed,"label":label,"partner":partner}});
        async move { request(&app, &member, Method::POST, RECORDS, MEMBER, body, None).await }
    };
    create("names-second", &fixture.keys.second)
        .await
        .success(StatusCode::CREATED);
    let before = fixture.durable_state().await;
    let unreachable = create("names-foreign", &fixture.keys.foreign).await;
    unreachable.problem(StatusCode::CONFLICT, "mutation.conflict");
    unreachable.assert_same_problem(&create("names-missing", &Uuid::new_v4().to_string()).await);
    assert_eq!(
        fixture.durable_state().await,
        before,
        "refused writes leave nothing behind"
    );
    let get = |id: String| {
        let app = fixture.app.clone();
        let member = member.clone();
        async move {
            request(
                &app,
                &member,
                Method::GET,
                &format!("/v1/records/organizations/{id}"),
                MEMBER,
                Value::Null,
                None,
            )
            .await
        }
    };
    let missing = get(Uuid::new_v4().to_string()).await;
    assert!(missing.status.is_client_error(), "{}", missing.body);
    for id in [fixture.keys.allowed.clone(), fixture.keys.second.clone()] {
        let reply = get(id).await;
        assert_ne!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.assert_same_problem(&missing);
    }
    fixture.database.cleanup().await;
}

/// PostgreSQL decides whether a record may be tombstoned from every reference
/// to it, also from a Record type the caller's policy role may not query. The
/// answer is a refusal that says nothing about that Record type.
#[tokio::test]
async fn a_tombstone_refused_by_a_hidden_record_type_does_not_name_it() {
    const ARCHIVIST: &str = "archivist";
    let mut project = partner_project();
    project["accessProfiles"][ARCHIVIST] = json!({
        "principalClaim":"sub","actorKind":"human","requiredScopes":["records:archive"],
        "permissions":{"records":[{
            "recordType":"organization","rowBoundaries":"unrestricted",
            "operations":["get","tombstone"],"readableFields":["name"]
        }]}
    });
    let fixture = Fixture::configured(Duration::from_secs(2), project, Vec::new(), |service| {
        service
    })
    .await;
    let archivist = mint(&fixture.idp, ARCHIVIST, "records:archive", &[]);
    let organizations = "/v1/records/organizations";
    let referenced = &fixture.keys.foreign;
    let facility = fixture.seed(Some(referenced), "hidden-facility").await;
    let facility = facility.success(StatusCode::CREATED).record_id();
    let unreferenced = request(
        &fixture.app,
        &fixture.steward(),
        Method::POST,
        organizations,
        MEMBERSHIP_WRITER,
        json!({"data":{"name":"unreferenced","owner":MEMBER}}),
        None,
    )
    .await
    .success(StatusCode::CREATED)
    .record_id();
    let send = |method: Method, path: String, if_match: Option<String>| {
        let (app, archivist) = (fixture.app.clone(), archivist.clone());
        async move {
            request(
                &app,
                &archivist,
                method,
                &path,
                ARCHIVIST,
                Value::Null,
                if_match.as_deref(),
            )
            .await
        }
    };
    let tombstone = |id: String| {
        let path = format!("{organizations}/{id}");
        let read = send(Method::GET, path.clone(), None);
        let send = &send;
        async move {
            let etag = read.await.success(StatusCode::OK).etag().to_owned();
            send(Method::DELETE, path, Some(etag)).await
        }
    };

    // The policy role of this profile may not query the referencing table.
    let table = &fixture.registry.entities()["facility"].physical_table;
    let role = registry_breg::postgres::policy_role_name(
        &fixture.database.runtime_role,
        registry_breg::generated_ddl::PolicyRoleKind::Record,
        ARCHIVIST,
    );
    let may_query: bool = fixture
        .database
        .admin
        .query_one(
            "SELECT pg_catalog.has_table_privilege($1, $2, 'SELECT')",
            &[&role.as_str(), &format!("registry_data.\"{table}\"")],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!may_query);
    let hidden = send(Method::GET, record(&facility), None).await;
    let unknown = send(Method::GET, record(&Uuid::new_v4().to_string()), None).await;
    assert!(hidden.status.is_client_error(), "{}", hidden.body);
    hidden.assert_same_problem(&unknown);

    let before = fixture.durable_state().await;
    let refused = tombstone(referenced.clone()).await;
    refused.problem(StatusCode::CONFLICT, "mutation.conflict");
    assert_eq!(fixture.durable_state().await, before);
    let text = std::str::from_utf8(&refused.bytes).unwrap().to_lowercase();
    for hidden in [
        "facility",
        "facilities",
        "membership",
        "hidden-facility",
        "constraint",
        "foreign",
        "breg_",
        "registry_",
        "23503",
        facility.as_str(),
        table.as_str(),
    ] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    // The same caller tombstones an organization nothing references.
    tombstone(unreferenced).await.success(StatusCode::OK);
    fixture.database.cleanup().await;
}

#[derive(Clone, Default)]
struct Logs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn a_batch_item_after_a_reference_read_runs_under_the_written_types_boundaries() {
    // The claim-bounded writer reads every organisation but writes facilities
    // of its claimed organisations only. Reading a referenced organisation
    // sets the organisation's row boundaries for that read alone, so the next
    // item reaches exactly the facilities it would reach without that read.
    let fixture = Fixture::configured(
        Duration::from_secs(2),
        partner_project(),
        Vec::new(),
        |service| service,
    )
    .await;
    let claimed = fixture.claimed();
    // A row's ETag is per profile, so the writer creates the row it renames.
    let own = request(
        &fixture.app,
        &claimed,
        Method::POST,
        RECORDS,
        "claimed",
        json!({"data":{"organization":fixture.keys.allowed,"label":"own"}}),
        None,
    )
    .await
    .success(StatusCode::CREATED);
    let foreign = fixture.seed(Some(&fixture.keys.foreign), "foreign").await;
    let batch = |first: Value, then: &Reply, label: &str| {
        let app = fixture.app.clone();
        let claimed = claimed.clone();
        let body = json!({"items":[
            {"operation":"create","data":first},
            {"operation":"patch","recordId":then.record_id(),"ifMatch":then.etag(),"patch":patch("label", label)}
        ]});
        async move {
            request(
                &app,
                &claimed,
                Method::POST,
                &format!("{RECORDS}:batch"),
                "claimed",
                body,
                None,
            )
            .await
        }
    };
    let names_partner = |label: &str| json!({"organization":fixture.keys.allowed,"label":label,"partner":fixture.keys.allowed});
    let plain = |label: &str| json!({"organization":fixture.keys.allowed,"label":label});
    let before = fixture.durable_state().await;
    let refused = batch(plain("plain-first"), &foreign, "taken").await;
    assert!(refused.status.is_client_error(), "{}", refused.body);
    refused.assert_same_problem(&batch(names_partner("partner-first"), &foreign, "taken").await);
    assert_eq!(fixture.durable_state().await, before);
    batch(names_partner("partner-then-own"), &own, "renamed")
        .await
        .success(StatusCode::OK);
    let read = request(
        &fixture.app,
        &claimed,
        Method::GET,
        &record(&own.record_id()),
        "claimed",
        Value::Null,
        None,
    )
    .await
    .success(StatusCode::OK);
    assert_eq!(read.body["data"]["domainData"]["label"], "renamed");
    fixture.database.cleanup().await;
}
