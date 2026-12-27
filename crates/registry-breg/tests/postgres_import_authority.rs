// SPDX-License-Identifier: Apache-2.0
//! Proves an `import` grant loads records only inside an operator-opened
//! import authority: run creation and every chunk are admitted against an
//! open authority for the same entity and profile, under the contract it was
//! opened for, before its expiry, within its volume, and for a pinned input when inputs
//! are pinned. Every authority transition leaves one audit record.

#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedClaimValue,
    VerifiedRequestClaims,
};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::cursor::CursorCodec;
use registry_breg::import_authority::{
    ImportAuthority, ImportAuthorityCloseRequest, ImportAuthorityError, ImportAuthorityOpenRequest,
    ImportAuthorityOperatorService, ImportAuthorityStatus, DEFAULT_IMPORT_AUTHORITY_WINDOW,
};
use registry_breg::instance_claim::{InstanceClaimError, InstanceClaimService};
use registry_breg::migration::{
    apply_verified_package, plan_verified_package, ActivationDeployment, ApplyPrecondition,
    ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest, MigrationError,
};
use registry_breg::mutation::install_mutation_schema;
use registry_breg::open_work_report::{OpenImportRunImpact, OpenWorkBlocked};
use registry_breg::package::{
    load_package, prepare_package, PackageBuildRequest, PackageLoadContext,
    PackageMigrationPlanInput, PackageSourceFile, VerifiedPackage,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    managed_schema_fingerprint, settle_import_work_for_test, ExpectedManagedCatalog,
    ExpectedRegistryIdentity, PostgresRecordMutationService, PostgresRecordReadService,
    RegistryLockKey, RegistryStateTestIdentity,
};
use registry_breg::CompiledRegistry;
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::Service as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const PRINCIPAL: &str = "import-authority-principal";
const PACKAGE_ID: &str = "import-authority-registry";
const PACKAGE_REVISION: &str = "package-import-1";
const SUCCESSOR_REVISION: &str = "package-import-2";

const FIXTURE: &str = r#"{
  "apiVersion":"id.registrystack.org/formats/breg/project/v1",
  "kind":"BRegProject",
  "project":{"id":"import-authority-registry","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
  "datasets":{"test-dataset": {}},
          "recordTypes":{"widget": {"primaryDataset":"test-dataset","route":"widgets","mutationMode":"mutable","classification":"public",
    "mutationPolicy":{"create":"proposal-required"},
    "batch":{"maximumItems":3,"maximumBytes":8192},
    "constraints":[{"type":"unique","fields":["label"]}],
    "fields":[
      {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
      {"id":"label","type":"string","maximumLength":128,"required":true,"classification":"public"}
    ]
  },"gadget": {"primaryDataset":"test-dataset","route":"gadgets","mutationMode":"mutable","classification":"public",
    "batch":{"maximumItems":3,"maximumBytes":8192},
    "fields":[
      {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
      {"id":"label","type":"string","maximumLength":128,"required":true,"classification":"public"}
    ]
  },"ledger": {"primaryDataset":"test-dataset","route":"ledgers","mutationMode":"mutable","classification":"public",
    "batch":{"maximumItems":3,"maximumBytes":8192},
    "fields":[
      {"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"public"},
      {"id":"label","type":"string","maximumLength":128,"required":true,"classification":"public"}
    ]
  }},
  "accessProfiles":{"loader": {"default":true,"principalClaim":"registry_principal","requiredScopes":["records:write"],
    "permissions":{"records":[{
      "recordType":"widget","operations":["import"],
      "readableFields":["jurisdiction","label"],"writableFields":["jurisdiction","label"],
      "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
    },{
      "recordType":"gadget","operations":["import"],
      "readableFields":["jurisdiction","label"],"writableFields":["jurisdiction","label"],
      "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
    },{
      "recordType":"ledger","operations":["create","batch"],
      "readableFields":["jurisdiction","label"],"writableFields":["jurisdiction","label"],
      "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
    }]}
  },"second-loader": {"principalClaim":"registry_principal","requiredScopes":["records:write"],
    "permissions":{"records":[{
      "recordType":"widget","operations":["import"],
      "readableFields":["jurisdiction","label"],"writableFields":["jurisdiction","label"],
      "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
    }]}
  }}
}"#;

fn compiled_registry() -> CompiledRegistry {
    let project = parse_project_json(FIXTURE.as_bytes()).expect("fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles")
}

async fn activation_packages() -> (VerifiedPackage, VerifiedPackage) {
    activation_packages_with(|successor| {
        successor["recordTypes"]["widget"]["fields"]
            .as_array_mut()
            .expect("widget fields are an array")
            .push(json!({
                "id":"note", "type":"string", "maximumLength":64,
                "classification":"public"
            }));
    })
    .await
}

/// Successor packages that change no rule of an import: another Record type
/// gains a field, and the imported one other labels.
async fn unchanged_import_packages() -> (VerifiedPackage, VerifiedPackage) {
    activation_packages_with(|successor| {
        successor["recordTypes"]["widget"]["label"] = json!("Registered widget");
        successor["recordTypes"]["ledger"]["fields"]
            .as_array_mut()
            .expect("ledger fields are an array")
            .push(json!({
                "id":"note", "type":"string", "maximumLength":64,
                "classification":"public"
            }));
    })
    .await
}

async fn activation_packages_with(
    change: impl FnOnce(&mut Value),
) -> (VerifiedPackage, VerifiedPackage) {
    let mut initial_source: Value = serde_json::from_str(FIXTURE).expect("fixture JSON parses");
    initial_source["package"] = json!({"sourceRevision":"import-authority-fixture"});
    let initial = activation_package(&initial_source, None).await;

    let mut successor_source = initial_source;
    change(&mut successor_source);
    let successor = activation_package(
        &successor_source,
        Some((initial.registry(), initial.package_digest())),
    )
    .await;
    (initial, successor)
}

async fn activation_package(
    source: &Value,
    prior: Option<(&CompiledRegistry, &str)>,
) -> VerifiedPackage {
    let bytes = serde_json::to_vec(source).expect("activation fixture serializes");
    let project = parse_project_json(&bytes).expect("activation fixture parses");
    let registry = compile_project(&project, &[], CompileProfile::Production)
        .expect("activation fixture compiles for production");
    let fingerprint_database = TestDatabase::create(1).await;
    fingerprint_database.provision_policy_roles(&registry).await;
    let (mut migration, task) = fingerprint_database.connect_migration().await;
    let transaction = migration
        .transaction()
        .await
        .expect("fingerprint transaction begins");
    install_compiled_schema(&transaction, &registry, &fingerprint_database.runtime_role)
        .await
        .expect("fingerprint schema installs");
    let fingerprint = managed_schema_fingerprint(
        &transaction,
        &fingerprint_database.runtime_role,
        &ExpectedManagedCatalog::compiled(&registry),
    )
    .await
    .expect("fingerprint derives");
    transaction
        .rollback()
        .await
        .expect("fingerprint transaction rolls back");
    drop(migration);
    task.abort();
    fingerprint_database.cleanup().await;

    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: prior.map(|(_, digest)| digest.to_owned()),
        compiler_source_revision: "import-authority-fixture".to_owned(),
        schema_fingerprint: fingerprint,
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes,
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys: []
"#
            .to_vec(),
        },
        migration_plan: prior.map_or(
            PackageMigrationPlanInput::InitialCompiledDdl,
            |(registry, _)| PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(registry.clone()),
            },
        ),
    })
    .expect("activation package prepares");
    let root = tempfile::tempdir_in(
        std::env::temp_dir()
            .canonicalize()
            .expect("temporary root canonicalizes"),
    )
    .expect("package root creates");
    let package = root.path().join("package");
    prepared
        .publish_to_directory(&package)
        .expect("activation package publishes");
    load_package(
        &package,
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        },
    )
    .expect("activation package loads")
}

fn activation_request<'a>(
    database: &'a TestDatabase,
    package: &'a VerifiedPackage,
    precondition: ApplyPrecondition<'a>,
    plan: bool,
) -> ApplyVerifiedPackageRequest<'a> {
    let deployment = ActivationDeployment::new(
        "local",
        "import-authority-instance",
        "import-authority-database",
    );
    let roles = ApplyRoles::new(&database.migration_role, &database.runtime_role);
    let timeouts = ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60))
        .expect("activation timeouts are bounded");
    if plan {
        ApplyVerifiedPackageRequest::plan(
            &database.migration_config,
            package,
            deployment,
            precondition,
            roles,
            timeouts,
        )
    } else {
        ApplyVerifiedPackageRequest::new(
            &database.migration_config,
            package,
            deployment,
            precondition,
            roles,
            timeouts,
            database.activation_audit(),
        )
        .with_accepted_blocks(u64::MAX)
    }
}

struct Harness {
    database: TestDatabase,
    registry: Arc<CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    audit_profile: AuditProfile,
    app: axum::Router,
}

impl Harness {
    async fn create() -> Self {
        Self::create_with(compiled_registry()).await
    }

    async fn create_with(registry: CompiledRegistry) -> Self {
        let registry = Arc::new(registry);
        let database = TestDatabase::create(8).await;
        database.provision_policy_roles(&registry).await;
        let (migration, migration_task) = database.connect_migration().await;
        install_compiled_schema(&migration, &registry, &database.runtime_role)
            .await
            .expect("migration installs the compiler-owned schema");
        let identity = initialize_compiled_registry_state_for_test(
            &migration,
            &database.runtime_role,
            &registry,
            RegistryStateTestIdentity {
                package_id: PACKAGE_ID,
                database_id: "import-authority-database",
                label: PACKAGE_REVISION,
            },
        )
        .await
        .expect("active package identity is initialized");
        migration_task.abort();
        let lock_key = RegistryLockKey::derive(PACKAGE_ID).expect("lock key derives");
        let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into())
            .expect("test owns a keyed audit profile");
        let app = build_router(
            &database,
            registry.clone(),
            identity.clone(),
            lock_key,
            audit_profile.clone(),
        );
        Self {
            database,
            registry,
            identity,
            lock_key,
            audit_profile,
            app,
        }
    }

    /// The harness over a database `initial` was really applied to.
    async fn activated(initial: &VerifiedPackage) -> Self {
        let database = TestDatabase::create(8).await;
        database.provision_policy_roles(initial.registry()).await;
        let active = apply_verified_package(activation_request(
            &database,
            initial,
            ApplyPrecondition::InitialActivation,
            false,
        ))
        .await
        .expect("initial package activates");
        let registry = Arc::new(initial.registry().clone());
        let lock_key = RegistryLockKey::derive(PACKAGE_ID)
            .expect("lock key derives")
            .for_posture(initial.posture());
        let audit_profile = AuditProfile::production_from_secret_bytes(vec![0x7c; 32].into())
            .expect("test owns a keyed audit profile");
        let app = build_router(
            &database,
            registry.clone(),
            active.clone(),
            lock_key,
            audit_profile.clone(),
        );
        Self {
            database,
            registry,
            identity: active,
            lock_key,
            audit_profile,
            app,
        }
    }

    /// Apply `successor` over the serving package and answer the harness a
    /// restarted process serves it through.
    async fn apply(self, successor: &VerifiedPackage) -> Self {
        let identity = apply_verified_package(activation_request(
            &self.database,
            successor,
            ApplyPrecondition::Successor {
                current: &self.identity,
            },
            false,
        ))
        .await
        .expect("successor package activates");
        let registry = Arc::new(successor.registry().clone());
        let app = build_router(
            &self.database,
            registry.clone(),
            identity.clone(),
            self.lock_key,
            self.audit_profile.clone(),
        );
        Self {
            registry,
            identity,
            app,
            ..self
        }
    }

    async fn run_state(&self, run_id: &str) -> (String, Option<String>, i64) {
        let row = self
            .database
            .admin
            .query_one(
                "SELECT status, blocked_reason, committed_items
                   FROM registry_internal.registry_ingestion_runs
                  WHERE run_id = $1",
                &[&Uuid::parse_str(run_id).expect("run id")],
            )
            .await
            .expect("administrator reads the run");
        (row.get(0), row.get(1), row.get(2))
    }

    fn operator(&self) -> ImportAuthorityOperatorService {
        self.operator_under(&self.identity)
    }

    fn operator_under(
        &self,
        identity: &ExpectedRegistryIdentity,
    ) -> ImportAuthorityOperatorService {
        ImportAuthorityOperatorService::new_for_test(
            identity.clone(),
            ExpectedManagedCatalog::compiled(&self.registry),
            self.lock_key,
            self.database.migration_config.clone(),
            self.database.migration_role.clone(),
            self.database.runtime_role.clone(),
            self.database.audit(self.audit_profile.clone()),
            self.registry.clone(),
        )
    }

    fn claims(&self) -> InstanceClaimService {
        InstanceClaimService::new_for_test(
            self.identity.clone(),
            ExpectedManagedCatalog::compiled(&self.registry),
            self.lock_key,
            self.database.migration_config.clone(),
            self.database.runtime_config.clone(),
            self.database.migration_role.clone(),
            self.database.runtime_role.clone(),
            self.database.audit(self.audit_profile.clone()),
            self.registry.as_ref().clone(),
        )
    }

    /// Hold the exclusive migration lock from a second session, as an apply,
    /// an adoption, or a migration reconcile does.
    async fn hold_migration_lock(&self) -> (tokio_postgres::Client, tokio::task::JoinHandle<()>) {
        let (holder, holder_task) = self.database.connect_admin().await;
        holder
            .execute(
                "SELECT pg_catalog.pg_advisory_lock($1)",
                &[&self.lock_key.get()],
            )
            .await
            .expect("a second session takes the migration lock");
        (holder, holder_task)
    }

    async fn release_migration_lock(&self, holder: tokio_postgres::Client) {
        holder
            .execute(
                "SELECT pg_catalog.pg_advisory_unlock($1)",
                &[&self.lock_key.get()],
            )
            .await
            .expect("the second session releases the migration lock");
    }

    async fn simulate_restored_copy(&self) {
        self.database
            .admin
            .execute(
                "UPDATE registry_internal.registry_state
                    SET database_oid = 1
                  WHERE singleton",
                &[],
            )
            .await
            .expect("test simulates a restored copy");
    }

    async fn open(
        &self,
        entity_id: &str,
        profile_id: &str,
        max_items: i64,
        input_digests: &[String],
    ) -> ImportAuthority {
        self.operator()
            .open(open_request(
                entity_id,
                profile_id,
                max_items,
                input_digests,
            ))
            .await
            .expect("the operator opens an import authority")
    }

    async fn close(&self, authority_id: Uuid) -> ImportAuthority {
        self.operator()
            .close(ImportAuthorityCloseRequest {
                authority_id,
                operator_reference: "operator-b",
                reason: "load finished",
            })
            .await
            .expect("the operator closes the authority")
    }

    /// Activate a successor that serves `registry`, as `bregctl apply` would,
    /// and answer the HTTP surface a restarted process serves under it.
    async fn activate_successor(
        &self,
        registry: Arc<CompiledRegistry>,
    ) -> (axum::Router, ExpectedRegistryIdentity) {
        let successor = ExpectedRegistryIdentity {
            package_digest: registry_breg::postgres::test_package_digest(SUCCESSOR_REVISION),
            activation_id: registry_breg::postgres::test_activation_id(SUCCESSOR_REVISION),
            ..self.identity.clone()
        };
        let changed = self
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_state
                    SET active_package_digest = $1, active_activation_id = $2::text::uuid
                  WHERE singleton",
                &[&successor.package_digest, &successor.activation_id],
            )
            .await
            .expect("successor revision activates");
        assert_eq!(changed, 1);
        let (mut admin, admin_task) = self.database.connect_admin().await;
        let audit = self.database.audit(self.audit_profile.clone());
        for entry in settle_import_work_for_test(&mut admin, &registry, &successor)
            .await
            .expect("the activation settles import work")
        {
            audit.append(entry).await.expect("the entry is accepted");
        }
        admin_task.abort();
        let app = build_router(
            &self.database,
            registry,
            successor.clone(),
            self.lock_key,
            self.audit_profile.clone(),
        );
        (app, successor)
    }

    /// Move one authority's whole window into the past, as the passage of
    /// time would, without touching its status.
    async fn age_past_expiry(&self, authority_id: Uuid) {
        let changed = self
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_import_authorities
                    SET opened_at = now() - interval '2 days',
                        expires_at = now() - interval '1 day'
                  WHERE authority_id = $1",
                &[&authority_id],
            )
            .await
            .expect("administrator ages the authority");
        assert_eq!(changed, 1);
    }

    async fn authority(&self, authority_id: Uuid) -> (String, i64) {
        let row = self
            .database
            .admin
            .query_one(
                "SELECT status, committed_items
                   FROM registry_internal.registry_import_authorities
                  WHERE authority_id = $1",
                &[&authority_id],
            )
            .await
            .expect("administrator reads the authority");
        (row.get(0), row.get(1))
    }

    async fn run_authority(&self, run_id: &str) -> Option<Uuid> {
        self.database
            .admin
            .query_one(
                "SELECT import_authority_id FROM registry_internal.registry_ingestion_runs
                  WHERE run_id = $1",
                &[&Uuid::parse_str(run_id).expect("run id")],
            )
            .await
            .expect("administrator reads the run")
            .get(0)
    }

    async fn run_count(&self) -> i64 {
        self.database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_ingestion_runs",
                &[],
            )
            .await
            .expect("administrator counts runs")
            .get(0)
    }

    /// The authority audit records, oldest first. Each is one `response`
    /// entry correlated by its authority id.
    async fn authority_records(&self, authority_id: Uuid) -> Vec<Value> {
        self.database
            .audit_entries()
            .into_iter()
            .filter(|entry| {
                entry["schema"] == "breg-import-authority-audit/v2"
                    && entry["correlation"] == authority_id.to_string()
            })
            .map(|mut entry| {
                assert_eq!(entry["phase"], "response");
                entry["record"].take()
            })
            .collect()
    }

    async fn create_run(
        &self,
        app: &axum::Router,
        entity_route: &str,
        profile_id: &str,
        plan: &Plan,
        package_revision: &str,
    ) -> axum::response::Response {
        self.create_run_for_package_digest(
            app,
            entity_route,
            profile_id,
            plan,
            &registry_breg::postgres::test_package_digest(package_revision),
        )
        .await
    }

    async fn create_run_for_package_digest(
        &self,
        app: &axum::Router,
        entity_route: &str,
        profile_id: &str,
        plan: &Plan,
        package_digest: &str,
    ) -> axum::response::Response {
        send(
            app,
            Method::POST,
            &format!("/v1/records/{entity_route}/ingestion-runs?accessProfile={profile_id}"),
            json!({
                "operation": plan.items[0]["operation"],
                "profileId": profile_id,
                "packageRevision": package_digest,
                "schemaFingerprint": self.identity.schema_fingerprint,
                "inputDigest": plan.input_digest,
                "inputLength": plan.input_length,
                "itemCount": plan.items.len(),
                "chunkCount": plan.chunks.len(),
                "chunkAlgorithmVersion": "greedy-canonical-http-batch-v1",
            }),
        )
        .await
    }

    async fn created_run(&self, entity_route: &str, profile_id: &str, plan: &Plan) -> String {
        let response = self
            .create_run(&self.app, entity_route, profile_id, plan, PACKAGE_REVISION)
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        body_json(response).await["run"]["runId"]
            .as_str()
            .expect("run id")
            .to_owned()
    }

    async fn created_run_for_active_package(
        &self,
        entity_route: &str,
        profile_id: &str,
        plan: &Plan,
    ) -> String {
        let response = self
            .create_run_for_package_digest(
                &self.app,
                entity_route,
                profile_id,
                plan,
                &self.identity.package_digest,
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        body_json(response).await["run"]["runId"]
            .as_str()
            .expect("run id")
            .to_owned()
    }

    async fn submit(
        &self,
        entity_route: &str,
        profile_id: &str,
        run_id: &str,
        plan: &Plan,
        index: usize,
    ) -> axum::response::Response {
        send(
            &self.app,
            Method::POST,
            &format!(
                "/v1/records/{entity_route}/ingestion-runs/{run_id}/chunks?accessProfile={profile_id}"
            ),
            plan.chunk_body(index),
        )
        .await
    }

    async fn committed_chunk(&self, run_id: &str, plan: &Plan, index: usize) {
        let response = self.submit("widgets", "loader", run_id, plan, index).await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    async fn cancelled_run(&self, run_id: &str) {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/v1/records/widgets/ingestion-runs/{run_id}/cancel?accessProfile=loader"
            ))
            .body(Body::empty())
            .expect("cancellation request");
        request.extensions_mut().insert(claims());
        let mut app = self.app.clone();
        let response = app.call(request).await.expect("cancellation response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body_json(response).await["run"]["status"], "cancelled");
    }

    /// Put an admitted run in a valid blocked state without changing its
    /// authority. This isolates whether admission treats `blocked` itself as
    /// occupying the authority, rather than relying on a closed, expired, or
    /// exhausted authority to refuse the next run.
    async fn block_run_while_authority_stays_open(&self, run_id: &str) {
        let changed = self
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_ingestion_runs
                    SET status = 'blocked', blocked_reason = 'active_package_changed',
                        last_attempt_outcome = 'binding_changed', updated_at = now()
                  WHERE run_id = $1 AND status = 'open'",
                &[&Uuid::parse_str(run_id).expect("run id")],
            )
            .await
            .expect("administrator creates the isolated blocked-run fixture");
        assert_eq!(changed, 1);
    }

    /// Reproduce the state an upgrade from the earlier admission path may
    /// encounter: two non-terminal runs already bound to one authority.
    async fn duplicate_nonterminal_run(&self, run_id: &str) -> String {
        let source = Uuid::parse_str(run_id).expect("run id");
        let duplicate = Uuid::new_v4();
        let changed = self
            .database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_ingestion_runs
                     (run_id, created_issuer, created_subject, created_principal_reference,
                      package_revision, schema_fingerprint, entity_id, operation, profile_id,
                      bound_context_reference, input_digest, input_length, item_count,
                      chunk_count, chunk_algorithm_version, maximum_items, maximum_bytes,
                      import_authority_id, status, blocked_reason, next_chunk_index,
                      committed_items, committed_prefix_digest, last_attempt_outcome,
                      last_attempt_chunk_index, created_at, updated_at)
                 SELECT $2, created_issuer, created_subject, created_principal_reference,
                        package_revision, schema_fingerprint, entity_id, operation, profile_id,
                        bound_context_reference, input_digest, input_length, item_count,
                        chunk_count, chunk_algorithm_version, maximum_items, maximum_bytes,
                        import_authority_id, status, blocked_reason, next_chunk_index,
                        committed_items, committed_prefix_digest, last_attempt_outcome,
                        last_attempt_chunk_index, created_at + interval '1 microsecond',
                        updated_at + interval '1 microsecond'
                   FROM registry_internal.registry_ingestion_runs
                  WHERE run_id = $1",
                &[&source, &duplicate],
            )
            .await
            .expect("the earlier schema admits a second non-terminal run");
        assert_eq!(changed, 1);
        duplicate.to_string()
    }

    /// Submit the chunk and prove the run blocked on its authority: the
    /// refusal is `ingestion.run-blocked`, the run and its last attempt both
    /// report `importAuthorityClosed`, and no widget was written by the chunk.
    async fn blocked_chunk(&self, run_id: &str, plan: &Plan, index: usize) {
        let before = self.widget_count().await;
        let response = self.submit("widgets", "loader", run_id, plan, index).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "ingestion.run-blocked");
        // The run names why it blocked; the refusal names no single cause.
        assert_eq!(
            problem["detail"],
            "The ingestion run is blocked and refuses further chunks."
        );
        assert_eq!(self.widget_count().await, before);
        let run = send(
            &self.app,
            Method::GET,
            &format!("/v1/records/widgets/ingestion-runs/{run_id}?accessProfile=loader"),
            Value::Null,
        )
        .await;
        assert_eq!(run.status(), StatusCode::OK);
        let run = body_json(run).await;
        let run = if run.get("run").is_some() {
            run["run"].clone()
        } else {
            run
        };
        assert_eq!(run["status"], "blocked", "{run}");
        assert_eq!(run["blockedReason"], "importAuthorityClosed");
        assert_eq!(
            run["lastAttempt"]["outcome"], "importAuthorityClosed",
            "{run}"
        );
        assert_eq!(run["lastAttempt"]["chunkIndex"], index);
    }

    async fn widget_count(&self) -> i64 {
        self.record_count("widget").await
    }

    async fn record_count(&self, record_type: &str) -> i64 {
        let table = &self.registry.entities()[record_type].physical_table;
        self.database
            .admin
            .query_one(
                &format!("SELECT count(*) FROM registry_data.\"{table}\""),
                &[],
            )
            .await
            .expect("administrator counts records")
            .get(0)
    }

    /// The run audit records of one run, oldest first.
    async fn run_records(&self, run_id: &str) -> Vec<Value> {
        self.database
            .audit_records()
            .into_iter()
            .filter(|record| record["kind"] == "ingestionRun" && record["runId"] == run_id)
            .collect()
    }

    async fn refused_run(&self, entity_route: &str, profile_id: &str, plan: &Plan) {
        let before = self.run_count().await;
        let response = self
            .create_run(&self.app, entity_route, profile_id, plan, PACKAGE_REVISION)
            .await;
        assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
        assert_eq!(body_json(response).await["code"], "precondition.failed");
        assert_eq!(self.run_count().await, before, "a refused run never exists");
    }
}

fn open_request<'a>(
    entity_id: &'a str,
    profile_id: &'a str,
    max_items: i64,
    input_digests: &'a [String],
) -> ImportAuthorityOpenRequest<'a> {
    ImportAuthorityOpenRequest {
        entity_id,
        profile_id,
        max_items,
        expires_in: DEFAULT_IMPORT_AUTHORITY_WINDOW,
        input_digests,
        operator_reference: "operator-a",
        reason: "initial load of reviewed records",
    }
}

fn build_router(
    database: &TestDatabase,
    registry: Arc<CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    profile: AuditProfile,
) -> axum::Router {
    let audit = database.audit(profile);
    let pool = database
        .runtime_config
        .build_pool()
        .expect("bounded runtime pool builds");
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x53; 32]), Duration::from_secs(300))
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
    let mutations = PostgresRecordMutationService::new(
        pool,
        registry.clone(),
        identity.clone(),
        "import-authority-instance",
        lock_key,
        Duration::from_secs(2),
        audit,
    );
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
        .with_postgres_mutations(Arc::new(mutations)),
    ))
}

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn claims() -> VerifiedRequestClaims {
    claims_for(PRINCIPAL, "zone-a")
}

fn claims_for(principal: &str, jurisdiction: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        principal,
        BTreeSet::from(["records:write".to_owned()]),
        None,
        BTreeMap::from([(
            "jurisdiction".to_owned(),
            VerifiedClaimValue::direct_string(jurisdiction).expect("direct claim"),
        )]),
    )
    .expect("verified claims are bounded")
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Value,
) -> axum::response::Response {
    send_with_claims(app, method, uri, body, claims()).await
}

async fn send_with_claims(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Value,
    claims: VerifiedRequestClaims,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).expect("request JSON")))
        .expect("request");
    request.extensions_mut().insert(claims);
    let mut app = app.clone();
    app.call(request).await.expect("response")
}

async fn keyed_post(app: &axum::Router, uri: &str, body: Value) -> axum::response::Response {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", "application/json")
        .header("idempotency-key", Uuid::new_v4().to_string())
        .body(Body::from(serde_json::to_vec(&body).expect("request JSON")))
        .expect("request");
    request.extensions_mut().insert(claims());
    let mut app = app.clone();
    app.call(request).await.expect("response")
}

/// A Proposal Action that creates one Record of `record_type`.
fn create_action(record_type: &str) -> Value {
    json!({
        "execution":{"mode":"proposal","proposal":{"review":{"type":"none"},
            "reviewContext":{"id":format!("review-{record_type}"),
                "fields":{"proposedLabel":{"type":"input","input":"label"}}},
            "application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}},
        "inputs":[{"id":"label","type":"string","required":true,"maximumLength":128,
            "classification":"public"}],
        "plan":{"type":"fixed","effects":[{"id":"record","target":{"recordType":record_type},
            "operation":"create","set":{"label":{"fromInput":"label"},
                "jurisdiction":{"value":"zone-a"}}}]}
    })
}

async fn cancel_with_claims(
    app: &axum::Router,
    uri: &str,
    claims: VerifiedRequestClaims,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .body(Body::empty())
        .expect("cancellation request");
    request.extensions_mut().insert(claims);
    let mut app = app.clone();
    app.call(request).await.expect("cancellation response")
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .expect("response body");
    serde_json::from_slice(&bytes).expect("JSON response")
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One import input: its items, the greedy chunks the run announces, and the
/// digests the run and every chunk bind.
struct Plan {
    items: Vec<Value>,
    chunks: Vec<(usize, usize)>,
    input_digest: String,
    input_length: i64,
    chunk_digests: Vec<String>,
    prefix_digests: Vec<String>,
}

impl Plan {
    fn chunk_body(&self, index: usize) -> Value {
        let (start, end) = self.chunks[index];
        json!({
            "chunkIndex": index,
            "items": self.items[start..end],
            "digest": self.chunk_digests[index],
            "prefixDigest": self.prefix_digests[index],
        })
    }
}

fn plan(label_prefix: &str, count: usize) -> Plan {
    plan_items(
        (0..count)
            .map(|index| {
                json!({"operation":"create","data":{
                    "jurisdiction":"zone-a","label":format!("{label_prefix}-{index}")
                }})
            })
            .collect(),
    )
}

fn plan_items(items: Vec<Value>) -> Plan {
    let lines: Vec<Vec<u8>> = items
        .iter()
        .map(|item| {
            let mut line =
                registry_platform_canonical_json::canonicalize_json(item).expect("canonical JSON");
            line.push(b'\n');
            line
        })
        .collect();
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < items.len() {
        let end = (start + 3).min(items.len());
        chunks.push((start, end));
        start = end;
    }
    let chunk_digests = chunks
        .iter()
        .map(|&(start, end)| {
            hex_digest(
                &registry_platform_canonical_json::canonicalize_json(
                    &json!({"items": items[start..end]}),
                )
                .expect("canonical JSON"),
            )
        })
        .collect();
    let prefix_digests = chunks
        .iter()
        .map(|&(_, end)| hex_digest(&lines[..end].concat()))
        .collect();
    let input = lines.concat();
    Plan {
        items,
        chunks,
        input_digest: hex_digest(&input),
        input_length: input.len() as i64,
        chunk_digests,
        prefix_digests,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_run_is_refused_without_an_open_authority() {
    let harness = Harness::create().await;
    harness
        .refused_run("widgets", "loader", &plan("none", 2))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_authority_admits_a_run_that_names_it() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 10, &[]).await;
    assert_eq!(authority.status, ImportAuthorityStatus::Open);
    assert_eq!(
        authority.activation_id.to_string(),
        registry_breg::postgres::test_activation_id(PACKAGE_REVISION)
    );
    let run_id = harness
        .created_run("widgets", "loader", &plan("admitted", 4))
        .await;
    assert_eq!(
        harness.run_authority(&run_id).await,
        Some(authority.authority_id)
    );
    let opened = harness.authority_records(authority.authority_id).await;
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert_eq!(opened[0]["transition"], "opened");
    assert_eq!(opened[0]["operationId"], "breg.import_authority");
    assert_eq!(opened[0]["maxItems"], 10);
    for clear in ["operator-a", "initial load of reviewed records"] {
        assert!(
            !opened[0].to_string().contains(clear),
            "the operator reference and reason appear only as keyed hashes"
        );
    }
    assert!(opened[0]["operatorReference"].is_string());
    assert!(opened[0]["reasonReference"].is_string());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_run_needs_no_authority() {
    let harness = Harness::create().await;
    let run_id = harness
        .created_run("ledgers", "loader", &plan("ledger", 2))
        .await;
    assert_eq!(harness.run_authority(&run_id).await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authority_for_another_profile_does_not_admit_the_run() {
    let harness = Harness::create().await;
    harness.open("widget", "second-loader", 10, &[]).await;
    harness
        .refused_run("widgets", "loader", &plan("wrong-profile", 2))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authority_for_another_entity_does_not_admit_the_run() {
    let harness = Harness::create().await;
    harness.open("gadget", "loader", 10, &[]).await;
    harness
        .refused_run("widgets", "loader", &plan("wrong-entity", 2))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_larger_than_the_remaining_volume_never_starts() {
    let harness = Harness::create().await;
    harness.open("widget", "loader", 3, &[]).await;
    harness
        .refused_run("widgets", "loader", &plan("too-many", 4))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_authority_admits_only_the_pinned_input() {
    let harness = Harness::create().await;
    let reviewed = plan("reviewed", 2);
    let unreviewed = plan("unreviewed", 2);
    harness
        .open(
            "widget",
            "loader",
            10,
            std::slice::from_ref(&reviewed.input_digest),
        )
        .await;
    harness.refused_run("widgets", "loader", &unreviewed).await;
    harness.created_run("widgets", "loader", &reviewed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_authority_admits_no_run_and_records_its_close() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 10, &[]).await;
    let closed = harness.close(authority.authority_id).await;
    assert_eq!(closed.status, ImportAuthorityStatus::Closed);
    assert!(closed.closed_at.is_some());
    harness
        .refused_run("widgets", "loader", &plan("revoked", 2))
        .await;
    let again = harness.close(authority.authority_id).await;
    assert_eq!(again, closed, "closing a closed authority changes nothing");
    let records = harness.authority_records(authority.authority_id).await;
    let transitions: Vec<&str> = records
        .iter()
        .map(|record| record["transition"].as_str().expect("transition"))
        .collect();
    assert_eq!(transitions, ["opened", "closed"]);
    assert!(records[1]["operatorReference"].is_string());
    assert_ne!(
        records[1]["operatorReference"], records[0]["operatorReference"],
        "the close names its own operator"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_authority_admits_no_run_and_records_one_expiry() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 10, &[]).await;
    harness.age_past_expiry(authority.authority_id).await;
    harness
        .refused_run("widgets", "loader", &plan("expired", 2))
        .await;
    harness
        .refused_run("widgets", "loader", &plan("expired-again", 2))
        .await;
    assert_eq!(harness.authority(authority.authority_id).await.0, "expired");
    let records = harness.authority_records(authority.authority_id).await;
    let transitions: Vec<&str> = records
        .iter()
        .map(|record| record["transition"].as_str().expect("transition"))
        .collect();
    assert_eq!(transitions, ["opened", "expired"]);
    assert!(
        records[1].get("operatorReference").is_none(),
        "an observed expiry names no operator"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successor_that_changes_a_rule_supersedes_an_open_authority() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 10, &[]).await;
    let changed = FIXTURE.replacen(r#""maximumLength":128"#, r#""maximumLength":129"#, 1);
    let changed = parse_project_json(changed.as_bytes()).expect("changed fixture parses");
    let changed = compile_project(&changed, &[], CompileProfile::Authoring)
        .expect("changed fixture compiles");
    let (successor_app, successor) = harness.activate_successor(Arc::new(changed)).await;
    let before = harness.run_count().await;
    let response = harness
        .create_run(
            &successor_app,
            "widgets",
            "loader",
            &plan("superseded", 2),
            SUCCESSOR_REVISION,
        )
        .await;
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(harness.run_count().await, before);
    assert_eq!(
        harness.authority(authority.authority_id).await.0,
        "superseded"
    );
    let records = harness.authority_records(authority.authority_id).await;
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(records[1]["transition"], "superseded");
    assert_eq!(
        records[1]["activationId"],
        registry_breg::postgres::test_activation_id(SUCCESSOR_REVISION)
    );
    assert_eq!(
        records[1]["authorityActivationId"],
        authority.activation_id.to_string(),
        "the original authority activation remains distinct from the successor that supersedes it"
    );

    // The operator re-opens deliberately under the successor.
    let reopened = harness
        .operator_under(&successor)
        .open(open_request("widget", "loader", 10, &[]))
        .await
        .expect("a new authority opens under the successor");
    assert_eq!(
        reopened.activation_id.to_string(),
        registry_breg::postgres::test_activation_id(SUCCESSOR_REVISION)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_entity_holds_at_most_one_open_authority() {
    let harness = Harness::create().await;
    harness.open("widget", "loader", 10, &[]).await;
    assert_eq!(
        harness
            .operator()
            .open(open_request("widget", "second-loader", 10, &[]))
            .await
            .err(),
        Some(ImportAuthorityError::AlreadyOpen)
    );
    harness.open("gadget", "loader", 10, &[]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authority_opens_only_over_an_import_grant() {
    let harness = Harness::create().await;
    for (entity, profile) in [
        ("ledger", "loader"),
        ("gadget", "second-loader"),
        ("missing", "loader"),
    ] {
        assert_eq!(
            harness
                .operator()
                .open(open_request(entity, profile, 10, &[]))
                .await
                .err(),
            Some(ImportAuthorityError::NotImportable),
            "{entity}/{profile}"
        );
    }
    assert_eq!(
        harness
            .operator()
            .close(ImportAuthorityCloseRequest {
                authority_id: Uuid::new_v4(),
                operator_reference: "operator-b",
                reason: "no such authority",
            })
            .await
            .err(),
        Some(ImportAuthorityError::NotFound)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_expired_records_every_due_transition_once() {
    let harness = Harness::create().await;
    let widget = harness.open("widget", "loader", 10, &[]).await;
    let gadget = harness.open("gadget", "loader", 10, &[]).await;
    harness.age_past_expiry(widget.authority_id).await;
    let moved = harness
        .operator()
        .close_expired()
        .await
        .expect("close-expired settles due transitions");
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].authority_id, widget.authority_id);
    assert_eq!(moved[0].status, ImportAuthorityStatus::Expired);
    assert!(harness
        .operator()
        .close_expired()
        .await
        .expect("a second sweep")
        .is_empty());
    let listed = harness.operator().list().await.expect("list answers");
    assert_eq!(listed.len(), 2);
    let status = |id: Uuid| {
        listed
            .iter()
            .find(|authority| authority.authority_id == id)
            .expect("listed")
            .status
    };
    assert_eq!(status(widget.authority_id), ImportAuthorityStatus::Expired);
    assert_eq!(status(gadget.authority_id), ImportAuthorityStatus::Open);
    assert_eq!(
        harness.authority_records(widget.authority_id).await.len(),
        2
    );
}

/// Listing is a read. It answers while a write holds the shared registry
/// lock and while maintenance is not ready, records no transition, and names
/// the status an authority has already reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listing_takes_no_registry_lock_and_records_nothing() {
    let harness = Harness::create().await;
    let widget = harness.open("widget", "loader", 10, &[]).await;
    harness.age_past_expiry(widget.authority_id).await;

    // Hold the shared registry lock, as an in-flight write does, and leave
    // maintenance short of ready, as an interrupted apply does.
    let (holder, holder_task) = harness.database.connect_admin().await;
    holder
        .batch_execute(
            "UPDATE registry_internal.registry_state
                SET maintenance_status = 'failed',
                    maintenance_target_package_digest = 'successor'
              WHERE singleton;
             BEGIN",
        )
        .await
        .expect("the holder opens a transaction");
    holder
        .execute(
            "SELECT pg_catalog.pg_advisory_xact_lock_shared($1)",
            &[&harness.lock_key.get()],
        )
        .await
        .expect("the holder takes the shared registry lock");
    let listed = tokio::time::timeout(Duration::from_secs(30), harness.operator().list())
        .await
        .expect("listing does not wait for the registry lock")
        .expect("listing answers");
    holder
        .batch_execute(
            "COMMIT;
             UPDATE registry_internal.registry_state
                SET maintenance_status = 'ready',
                    maintenance_target_package_digest = NULL
              WHERE singleton",
        )
        .await
        .expect("the holder releases the lock");
    holder_task.abort();

    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].status, ImportAuthorityStatus::Expired);
    assert_eq!(
        harness.authority(widget.authority_id).await.0,
        "open",
        "listing records no transition"
    );
    assert_eq!(
        harness.authority_records(widget.authority_id).await.len(),
        1
    );
}

/// A migration lock another session holds past the lock timeout is reported
/// as held, never as unavailable storage, and opening, closing, and closing
/// expired authorities change nothing until it releases.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_migration_lock_is_reported_and_no_authority_changes() {
    let harness = Harness::create().await;
    let widget = harness.open("widget", "loader", 10, &[]).await;
    harness.age_past_expiry(widget.authority_id).await;
    let (holder, holder_task) = harness.hold_migration_lock().await;

    assert_eq!(
        harness
            .operator()
            .open(open_request("gadget", "loader", 10, &[]))
            .await
            .expect_err("opening waits for the held lock"),
        ImportAuthorityError::MigrationLockHeld
    );
    assert_eq!(
        harness
            .operator()
            .close(ImportAuthorityCloseRequest {
                authority_id: widget.authority_id,
                operator_reference: "operator-b",
                reason: "load finished",
            })
            .await
            .expect_err("closing waits for the held lock"),
        ImportAuthorityError::MigrationLockHeld
    );
    assert_eq!(
        harness
            .operator()
            .close_expired()
            .await
            .expect_err("closing expired authorities waits for the held lock"),
        ImportAuthorityError::MigrationLockHeld
    );
    assert_eq!(harness.authority(widget.authority_id).await.0, "open");
    assert_eq!(
        harness.authority_records(widget.authority_id).await.len(),
        1,
        "a refused change records no transition"
    );
    assert_eq!(harness.operator().list().await.unwrap().len(), 1);

    harness.release_migration_lock(holder).await;
    holder_task.abort();
    assert_eq!(harness.operator().close_expired().await.unwrap().len(), 1);
    assert_eq!(harness.authority(widget.authority_id).await.0, "expired");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runtime_role_cannot_open_close_or_reopen_an_authority() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 10, &[]).await;
    let (runtime, runtime_task) = harness.database.connect_admin().await;
    runtime
        .batch_execute(&format!(
            "SET ROLE \"{}\"",
            harness.database.runtime_role.as_str()
        ))
        .await
        .expect("the session takes the runtime role");
    let insert = runtime
        .execute(
            "INSERT INTO registry_internal.registry_import_authorities
                 (authority_id, entity_id, profile_id, operation, max_items,
                  activation_id, expires_at, operator_reference, reason_reference)
             VALUES ($1, 'gadget', 'loader', 'create', 5, gen_random_uuid(),
                     now() + interval '1 day', 'r', 'r')",
            &[&Uuid::new_v4()],
        )
        .await;
    assert!(insert.is_err(), "the runtime role cannot open an authority");
    let widen = runtime
        .execute(
            "UPDATE registry_internal.registry_import_authorities
                SET max_items = 1000 WHERE authority_id = $1",
            &[&authority.authority_id],
        )
        .await;
    assert!(widen.is_err(), "the runtime role cannot widen the volume");
    let close = runtime
        .execute(
            "UPDATE registry_internal.registry_import_authorities
                SET status = 'closed', closed_at = now() WHERE authority_id = $1",
            &[&authority.authority_id],
        )
        .await;
    assert!(close.is_err(), "only the operator closes an authority");

    harness.close(authority.authority_id).await;
    let reopened = runtime
        .execute(
            "UPDATE registry_internal.registry_import_authorities
                SET status = 'open', closed_at = NULL WHERE authority_id = $1",
            &[&authority.authority_id],
        )
        .await
        .expect("row security hides the terminal row from the runtime update");
    assert_eq!(reopened, 0, "the runtime role cannot reopen an authority");
    assert_eq!(harness.authority(authority.authority_id).await.0, "closed");
    runtime_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_authority_opens_no_direct_write_route() {
    let harness = Harness::create().await;
    harness.open("widget", "loader", 10, &[]).await;
    let item = json!({"jurisdiction":"zone-a","label":"direct"});
    for (method, uri, body) in [
        (
            Method::POST,
            "/v1/records/widgets?accessProfile=loader",
            item.clone(),
        ),
        (
            Method::POST,
            "/v1/records/widgets:batch?accessProfile=loader",
            json!({"items":[{"operation":"create","data":item}]}),
        ),
    ] {
        let response = send(&harness.app, method, uri, body).await;
        assert!(
            response.status() == StatusCode::NOT_FOUND
                || response.status() == StatusCode::METHOD_NOT_ALLOWED,
            "{uri} answered {}",
            response.status()
        );
    }
    assert_eq!(
        harness.widget_count().await,
        0,
        "no route but the ingestion run writes a widget"
    );
}

/// A `batch` grant can open a run on a Record type whose creates need a
/// Proposal. Only `import` may load it, so each chunk answers as the direct
/// write routes do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_grant_chunk_says_that_a_governed_create_needs_a_proposal() {
    let mut source: Value = serde_json::from_str(FIXTURE).expect("fixture JSON parses");
    source["recordTypes"]["ledger"]["mutationPolicy"] = json!({"create":"proposal-required"});
    // `register-gadget` creates another Record type, so no answer names it.
    let actions = [
        ("register-ledger", "ledger"),
        ("open-ledger", "ledger"),
        ("register-gadget", "gadget"),
    ];
    source["actions"] = actions
        .iter()
        .map(|(id, record_type)| ((*id).to_owned(), create_action(record_type)))
        .collect::<serde_json::Map<_, _>>()
        .into();
    source["accessProfiles"]["loader"]["permissions"]["actions"] = actions
        .iter()
        .map(|(id, record_type)| {
            json!({"action":id,"operations":["start"],"targets":[{"recordType":record_type,
                "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}]})
        })
        .collect();
    let project = parse_project_json(&serde_json::to_vec(&source).expect("fixture serializes"))
        .expect("governed batch fixture parses");
    let harness = Harness::create_with(
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("governed batch fixture compiles"),
    )
    .await;
    let load = plan("governed", 3);
    let run_id = harness.created_run("ledgers", "loader", &load).await;
    let chunk = harness.submit("ledgers", "loader", &run_id, &load, 0).await;
    let data = json!({"jurisdiction":"zone-a","label":"governed-direct"});
    let create = keyed_post(
        &harness.app,
        "/v1/records/ledgers?accessProfile=loader",
        json!({"data":data}),
    )
    .await;
    let batch = keyed_post(
        &harness.app,
        "/v1/records/ledgers:batch?accessProfile=loader",
        json!({"items":[{"operation":"create","data":data}]}),
    )
    .await;
    for (route, response) in [("chunk", chunk), ("create", create), ("batch", batch)] {
        assert_eq!(response.status(), StatusCode::CONFLICT, "{route}");
        let problem = body_json(response).await;
        assert_eq!(problem["code"], "mutation.proposal-required", "{route}");
        assert_eq!(
            problem["actions"],
            json!(["open-ledger", "register-ledger"]),
            "{route}"
        );
    }
    assert_eq!(harness.record_count("ledger").await, 0);
    let run = body_json(
        send(
            &harness.app,
            Method::GET,
            &format!("/v1/records/ledgers/ingestion-runs/{run_id}?accessProfile=loader"),
            Value::Null,
        )
        .await,
    )
    .await;
    let run = run.get("run").unwrap_or(&run);
    assert_eq!(run["status"], "open", "{run}");
    assert_eq!(run["lastAttempt"]["outcome"], "refused", "{run}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_chunk_that_breaks_a_conditional_rule_writes_and_spends_nothing() {
    let mut source: Value = serde_json::from_str(FIXTURE).expect("fixture JSON parses");
    source["recordTypes"]["widget"]["fields"]
        .as_array_mut()
        .expect("widget fields are listed")
        .push(json!({
            "id":"note","type":"string","maximumLength":64,"classification":"public",
            "requiredWhen":{"field":"label","equals":"ruled-1"}
        }));
    for profile in ["loader", "second-loader"] {
        let grant = &mut source["accessProfiles"][profile]["permissions"]["records"][0];
        for list in ["readableFields", "writableFields"] {
            grant[list]
                .as_array_mut()
                .expect("the grant lists its fields")
                .push(json!("note"));
        }
    }
    let project = parse_project_json(&serde_json::to_vec(&source).expect("fixture serializes"))
        .expect("rule fixture parses");
    let harness = Harness::create_with(
        compile_project(&project, &[], CompileProfile::Authoring).expect("rule fixture compiles"),
    )
    .await;
    let authority = harness.open("widget", "loader", 2, &[]).await;
    // `ruled-0` satisfies the rule and shares the chunk with `ruled-1`.
    let load = plan("ruled", 2);
    let run_id = harness.created_run("widgets", "loader", &load).await;

    let response = harness.submit("widgets", "loader", &run_id, &load, 0).await;
    let status = response.status();
    let problem = body_json(response).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");
    assert_eq!(problem["code"], "precondition.failed", "{problem}");

    assert_eq!(harness.widget_count().await, 0);
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("open".to_owned(), 0),
        "a refused chunk spends none of the authority"
    );
    let run = body_json(
        send(
            &harness.app,
            Method::GET,
            &format!("/v1/records/widgets/ingestion-runs/{run_id}?accessProfile=loader"),
            Value::Null,
        )
        .await,
    )
    .await;
    let run = run.get("run").unwrap_or(&run);
    assert_eq!(run["status"], "open", "{run}");
    assert_eq!(run["nextChunkIndex"], 0, "{run}");
    assert_eq!(run["committedItems"], 0, "{run}");
    assert_eq!(run["lastAttempt"]["outcome"], "refused", "{run}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_chunk_counts_against_the_authority_until_it_is_exhausted() {
    let harness = Harness::create().await;
    assert!(
        harness.registry.entities()["widget"]
            .change_control
            .as_ref()
            .unwrap()
            .required_for
            .contains(&registry_breg::contract::Operation::Create),
        "the explicit import capability is exercised on a Proposal-required create"
    );
    let authority = harness.open("widget", "loader", 5, &[]).await;
    let load = plan("counted", 5);
    let run_id = harness.created_run("widgets", "loader", &load).await;
    harness.committed_chunk(&run_id, &load, 0).await;
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("open".to_owned(), 3)
    );
    harness.committed_chunk(&run_id, &load, 1).await;
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("exhausted".to_owned(), 5)
    );
    assert_eq!(harness.widget_count().await, 5);

    let transitions: Vec<Value> = harness
        .authority_records(authority.authority_id)
        .await
        .iter()
        .map(|record| record["transition"].clone())
        .collect();
    assert_eq!(transitions, [json!("opened"), json!("exhausted")]);
    let runs = harness.run_records(&run_id).await;
    let committed = runs
        .iter()
        .filter(|record| record["outcome"] == "committed")
        .collect::<Vec<_>>();
    assert_eq!(committed.len(), 2);
    assert!(committed
        .iter()
        .all(|record| record["importAuthorityId"] == authority.authority_id.to_string()));
    harness
        .refused_run("widgets", "loader", &plan("after-exhaustion", 1))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_the_authority_blocks_the_next_chunk_and_keeps_committed_ones() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 10, &[]).await;
    let load = plan("revoked-mid-run", 6);
    let run_id = harness.created_run("widgets", "loader", &load).await;
    harness.committed_chunk(&run_id, &load, 0).await;
    harness.close(authority.authority_id).await;
    harness.blocked_chunk(&run_id, &load, 1).await;
    assert_eq!(
        harness.widget_count().await,
        3,
        "revoking never undoes data"
    );
    let blocked: Vec<Value> = harness
        .run_records(&run_id)
        .await
        .into_iter()
        .filter(|record| record["outcome"] == "blocked")
        .collect();
    assert_eq!(blocked.len(), 1, "{blocked:?}");
    assert_eq!(blocked[0]["blockedReason"], "import_authority_closed");
    assert_eq!(
        blocked[0]["importAuthorityId"],
        authority.authority_id.to_string()
    );
    // A blocked run stays blocked; a later chunk is refused without a second
    // blocked record.
    let again = harness.submit("widgets", "loader", &run_id, &load, 1).await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
    assert_eq!(
        harness
            .run_records(&run_id)
            .await
            .iter()
            .filter(|record| record["outcome"] == "blocked")
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_between_two_chunks_blocks_the_run_and_records_the_expiry() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 10, &[]).await;
    let load = plan("expires-mid-run", 6);
    let run_id = harness.created_run("widgets", "loader", &load).await;
    harness.committed_chunk(&run_id, &load, 0).await;
    harness.age_past_expiry(authority.authority_id).await;
    harness.blocked_chunk(&run_id, &load, 1).await;
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("expired".to_owned(), 3)
    );
    let transitions: Vec<Value> = harness
        .authority_records(authority.authority_id)
        .await
        .iter()
        .map(|record| record["transition"].clone())
        .collect();
    assert_eq!(transitions, [json!("opened"), json!("expired")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_releases_one_authority_for_the_next_import_run() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 6, &[]).await;
    let first = plan("first", 3);
    let second = plan("second", 3);
    let first_run = harness.created_run("widgets", "loader", &first).await;
    harness.refused_run("widgets", "loader", &second).await;
    harness.committed_chunk(&first_run, &first, 0).await;
    let second_run = harness.created_run("widgets", "loader", &second).await;
    harness.committed_chunk(&second_run, &second, 0).await;
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("exhausted".to_owned(), 6)
    );
    assert_eq!(harness.widget_count().await, 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_releases_one_authority_and_competing_announcements_stay_refused() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 6, &[]).await;
    let first = plan("cancel-first", 3);
    let successor = plan("cancel-successor", 3);
    let first_run = harness.created_run("widgets", "loader", &first).await;

    // Creation has no replay. Repeating the same announcement is a competing
    // creation and receives the same explicit precondition refusal as any
    // other run while the authority is occupied.
    harness.refused_run("widgets", "loader", &first).await;
    assert_eq!(harness.run_count().await, 1);

    harness.cancelled_run(&first_run).await;
    let successor_run = harness.created_run("widgets", "loader", &successor).await;
    harness.committed_chunk(&successor_run, &successor, 0).await;
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("open".to_owned(), 3)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_blocked_run_keeps_an_otherwise_open_authority_occupied() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 6, &[]).await;
    let blocked = plan("blocked-occupant", 3);
    let competing = plan("blocked-competitor", 3);
    let blocked_run = harness.created_run("widgets", "loader", &blocked).await;
    harness
        .block_run_while_authority_stays_open(&blocked_run)
        .await;

    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("open".to_owned(), 0),
        "the authority remains current, unexpired, and wholly unspent"
    );
    harness.refused_run("widgets", "loader", &competing).await;
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("open".to_owned(), 0),
        "the refusal is due to the blocked occupant, not authority settlement"
    );

    harness.cancelled_run(&blocked_run).await;
    let admitted = harness.created_run("widgets", "loader", &competing).await;
    harness.committed_chunk(&admitted, &competing, 0).await;
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("open".to_owned(), 3),
        "authorized cancellation releases the still-valid authority"
    );
    assert_eq!(harness.widget_count().await, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exact_chunk_replay_returns_its_receipt_without_spending_authority_twice() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 6, &[]).await;
    let load = plan("chunk-replay", 3);
    let run_id = harness.created_run("widgets", "loader", &load).await;

    let committed = harness.submit("widgets", "loader", &run_id, &load, 0).await;
    assert_eq!(committed.status(), StatusCode::OK);
    let committed = body_json(committed).await;
    assert_eq!(committed["receipt"]["replayed"], false);

    let replayed = harness.submit("widgets", "loader", &run_id, &load, 0).await;
    assert_eq!(replayed.status(), StatusCode::OK);
    let replayed = body_json(replayed).await;
    assert_eq!(replayed["receipt"]["replayed"], true);
    assert_eq!(replayed["receipt"]["batch"], committed["receipt"]["batch"]);
    assert_eq!(harness.widget_count().await, 3);
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("open".to_owned(), 3),
        "the retained receipt replay does not consume authority volume again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_import_run_admissions_under_one_authority_admit_exactly_one() {
    let harness = Harness::create().await;
    harness.open("widget", "loader", 6, &[]).await;
    let first = plan("concurrent-first", 3);
    let second = plan("concurrent-second", 3);

    let (first_response, second_response) = tokio::join!(
        harness.create_run(&harness.app, "widgets", "loader", &first, PACKAGE_REVISION),
        harness.create_run(&harness.app, "widgets", "loader", &second, PACKAGE_REVISION)
    );
    let mut responses = vec![first_response, second_response];
    responses.sort_by_key(|response| response.status());
    assert_eq!(responses[0].status(), StatusCode::CREATED);
    assert_eq!(responses[1].status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        body_json(responses.pop().expect("refusal")).await["code"],
        "precondition.failed"
    );
    assert_eq!(harness.run_count().await, 1);
}

/// An import that spans an activation changing none of its rules finishes:
/// the operator's authority keeps its volume and its expiry, and the run
/// takes its next chunk through the restarted process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_spans_an_activation_that_changes_none_of_its_rules() {
    let (initial, successor) = unchanged_import_packages().await;
    let harness = Harness::activated(&initial).await;
    let authority = harness.open("widget", "loader", 6, &[]).await;
    let load = plan("spanning", 6);
    let run = harness
        .created_run_for_active_package("widgets", "loader", &load)
        .await;
    harness.committed_chunk(&run, &load, 0).await;
    let planned = plan_verified_package(activation_request(
        &harness.database,
        &successor,
        ApplyPrecondition::Successor {
            current: &harness.identity,
        },
        true,
    ))
    .await
    .expect("the unchanged successor plans");
    assert_eq!(
        planned.open_import_runs,
        OpenImportRunImpact {
            continues: 1,
            blocked: 0,
            oldest_blocked_at: None,
        }
    );

    let harness = harness.apply(&successor).await;
    assert_eq!(harness.run_state(&run).await, ("open".to_owned(), None, 3));
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("open".to_owned(), 3)
    );
    harness.committed_chunk(&run, &load, 1).await;
    assert_eq!(
        harness.run_state(&run).await,
        ("complete".to_owned(), None, 6)
    );
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("exhausted".to_owned(), 6)
    );
    // The chunk committed before the activation still answers its retry.
    harness.committed_chunk(&run, &load, 0).await;
    assert_eq!(harness.widget_count().await, 6);
    harness.database.cleanup().await;
}

/// Each patch names the state of its Record by an `ETag` of the activation
/// that answered it, so no later chunk of a patch run could write after another
/// activation. Every activation blocks an open one and says so, also when it
/// changes no rule or activates the same package again. A create run beside it
/// continues.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_activation_blocks_an_open_patch_run() {
    let mut source: Value = serde_json::from_str(FIXTURE).expect("fixture JSON parses");
    source["package"] = json!({"sourceRevision":"import-authority-fixture"});
    source["accessProfiles"]["corrector"] = json!({
        "principalClaim":"registry_principal","requiredScopes":["records:write"],
        "permissions":{"records":[{
            "recordType":"ledger","operations":["create","get","patch","batch"],
            "readableFields":["jurisdiction","label"],"writableFields":["jurisdiction","label"],
            "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
        }]}
    });
    let initial = activation_package(&source, None).await;
    source["recordTypes"]["ledger"]["label"] = json!("Ledger entry");
    let successor = activation_package(
        &source,
        Some((initial.registry(), initial.package_digest())),
    )
    .await;
    let harness = Harness::activated(&initial).await;

    let seed = plan("seed", 6);
    let seeded = harness
        .created_run_for_active_package("ledgers", "corrector", &seed)
        .await;
    let mut patches = Vec::new();
    for index in 0..2 {
        let response = harness
            .submit("ledgers", "corrector", &seeded, &seed, index)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        for result in body_json(response).await["receipt"]["batch"]["results"]
            .as_array()
            .expect("the receipt names each Record")
        {
            patches.push(json!({
                "operation":"patch",
                "recordId":result["record"]["recordId"],
                "ifMatch":result["etag"],
                "patch":[{"op":"replace","path":"/data/label","value":"corrected"}],
            }));
        }
    }
    let corrections = plan_items(patches);
    let correcting = harness
        .created_run_for_active_package("ledgers", "corrector", &corrections)
        .await;
    let response = harness
        .submit("ledgers", "corrector", &correcting, &corrections, 0)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let more = plan("more", 6);
    let creating = harness
        .created_run_for_active_package("ledgers", "corrector", &more)
        .await;
    let response = harness
        .submit("ledgers", "corrector", &creating, &more, 0)
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    let request = |plan| {
        activation_request(
            &harness.database,
            &successor,
            ApplyPrecondition::Successor {
                current: &harness.identity,
            },
            plan,
        )
    };
    let planned = plan_verified_package(request(true))
        .await
        .expect("the successor plans");
    assert_eq!(
        (
            planned.open_import_runs.continues,
            planned.open_import_runs.blocked
        ),
        (1, 1)
    );
    let refused = apply_verified_package(request(false).with_accepted_blocks(0)).await;
    assert!(
        matches!(&refused, Err(MigrationError::OpenWorkBlocked(refused)) if refused.blocked() == 1),
        "{refused:?}"
    );

    let harness = harness.apply(&successor).await;
    let blocked = |items| {
        (
            "blocked".to_owned(),
            Some("active_package_changed".to_owned()),
            items,
        )
    };
    assert_eq!(harness.run_state(&correcting).await, blocked(3));
    let response = harness
        .submit("ledgers", "corrector", &correcting, &corrections, 1)
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(response).await["code"], "ingestion.run-blocked");
    let response = harness
        .submit("ledgers", "corrector", &creating, &more, 1)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let activated = harness
        .database
        .activation_audit_entries()
        .into_iter()
        .rfind(|entry| {
            entry["schema"] == registry_breg::migration::ACTIVATION_AUDIT_SCHEMA
                && entry["phase"] == "response"
        })
        .expect("the activation is answered");
    assert_eq!(
        activated["record"]["blockedOpenWork"],
        json!({"proposals": {}, "importRuns": 1})
    );

    // The same package again, as a role change activates it.
    let again = harness
        .created_run_for_active_package("ledgers", "corrector", &corrections)
        .await;
    let creating = harness
        .created_run_for_active_package("ledgers", "corrector", &plan("later", 3))
        .await;
    harness
        .database
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON registry_internal.registry_ingestion_runs FROM \"{}\"",
            harness.database.runtime_role.as_str()
        ))
        .await
        .expect("the runtime role loses a grant the role change restores");
    let role_change = || {
        activation_request(
            &harness.database,
            &successor,
            ApplyPrecondition::RoleChange {
                current: &harness.identity,
            },
            false,
        )
    };
    let refused = apply_verified_package(role_change().with_accepted_blocks(0)).await;
    assert!(
        matches!(&refused, Err(MigrationError::OpenWorkBlocked(refused)) if refused.blocked() == 1),
        "{refused:?}"
    );
    apply_verified_package(role_change().with_accepted_blocks(1))
        .await
        .expect("the accepted count applies");
    assert_eq!(harness.run_state(&again).await, blocked(0));
    assert_eq!(
        harness.run_state(&creating).await,
        ("open".to_owned(), None, 0)
    );
    harness.database.cleanup().await;
}

/// An activation that changes a rule of the import ends it with a reason: the
/// authority is superseded, the run is blocked, both in the activation and in
/// its audit, and only a newly opened authority admits more work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_activation_that_changes_an_import_rule_blocks_the_run() {
    let (initial, successor) = activation_packages().await;
    let harness = Harness::activated(&initial).await;
    let authority = harness.open("widget", "loader", 9, &[]).await;
    let load = plan("changed", 6);
    let run = harness
        .created_run_for_active_package("widgets", "loader", &load)
        .await;
    harness.committed_chunk(&run, &load, 0).await;

    // The plan counts the run, and an apply that does not accept the block
    // changes nothing: the run takes its next chunk under the old package.
    let request = |plan| {
        activation_request(
            &harness.database,
            &successor,
            ApplyPrecondition::Successor {
                current: &harness.identity,
            },
            plan,
        )
    };
    let planned = plan_verified_package(request(true))
        .await
        .expect("the successor plans");
    assert_eq!(
        (
            planned.open_import_runs.continues,
            planned.open_import_runs.blocked
        ),
        (0, 1)
    );
    assert!(planned.open_import_runs.oldest_blocked_at.is_some());
    assert_eq!(
        apply_verified_package(request(false).with_accepted_blocks(0)).await,
        Err(MigrationError::OpenWorkBlocked(OpenWorkBlocked {
            accepted: 0,
            proposals: BTreeMap::new(),
            proposals_that_may_be_blocked: 0,
            import_runs: 1,
        }))
    );
    assert_eq!(
        activation_state(&harness.database).await,
        ("ready".to_owned(), None, 1),
        "the refusal starts no maintenance and records no activation"
    );
    assert_eq!(harness.run_state(&run).await, ("open".to_owned(), None, 3));

    let harness = harness.apply(&successor).await;
    assert_eq!(
        harness.run_state(&run).await,
        (
            "blocked".to_owned(),
            Some("active_package_changed".to_owned()),
            3
        )
    );
    assert_eq!(
        harness.authority(authority.authority_id).await,
        ("superseded".to_owned(), 3)
    );
    let entries = harness.database.activation_audit_entries();
    let blocked = entries
        .iter()
        .find(|entry| entry["record"]["runId"] == run.as_str())
        .expect("the activation records the run it blocked");
    assert_eq!(blocked["record"]["outcome"], "blocked");
    assert_eq!(blocked["record"]["blockedReason"], "active_package_changed");
    assert!(entries.iter().any(|entry| {
        entry["record"]["authorityId"] == authority.authority_id.to_string()
            && entry["record"]["transition"] == "superseded"
    }));

    let refused = harness.submit("widgets", "loader", &run, &load, 1).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.run-blocked");
    assert_eq!(harness.widget_count().await, 3);
    let later = plan("later", 3);
    let refused = harness
        .create_run_for_package_digest(
            &harness.app,
            "widgets",
            "loader",
            &later,
            &harness.identity.package_digest,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED);
    harness.open("widget", "loader", 3, &[]).await;
    harness
        .created_run_for_active_package("widgets", "loader", &later)
        .await;
    harness.database.cleanup().await;
}

/// The protection of a restored copy does not rest on the activation: a copy
/// that activates an unchanged package still admits no import, and adopting
/// it supersedes the authority it carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unchanged_activation_in_a_restored_copy_revives_no_import() {
    let (initial, successor) = unchanged_import_packages().await;
    let harness = Harness::activated(&initial).await;
    let authority = harness.open("widget", "loader", 6, &[]).await;
    let load = plan("restored", 6);
    let run = harness
        .created_run_for_active_package("widgets", "loader", &load)
        .await;
    harness.committed_chunk(&run, &load, 0).await;
    harness.simulate_restored_copy().await;

    let harness = harness.apply(&successor).await;
    let claimed: i64 = harness
        .database
        .admin
        .query_one(
            "SELECT database_oid::bigint FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("administrator reads the claim")
        .get(0);
    assert_eq!(
        claimed, 1,
        "the activation claims nothing, so the copy refuses to serve"
    );

    let adoption = harness
        .claims()
        .adopt()
        .await
        .expect("the operator adopts the copy");
    assert_eq!(
        adoption.superseded_import_authorities,
        [authority.authority_id]
    );
    let refused = harness.submit("widgets", "loader", &run, &load, 1).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(refused).await["code"], "ingestion.run-blocked");
    assert_eq!(
        harness.run_state(&run).await,
        (
            "blocked".to_owned(),
            Some("import_authority_closed".to_owned()),
            3
        )
    );
    assert_eq!(harness.widget_count().await, 3);
    harness.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_and_apply_refuse_legacy_run_conflicts_before_maintenance_until_owner_recovery() {
    let (initial, successor) = activation_packages().await;
    let harness = Harness::activated(&initial).await;
    let active = harness.identity.clone();
    harness.open("widget", "loader", 9, &[]).await;
    let load = plan("legacy-conflict", 6);
    let retained = harness
        .created_run_for_active_package("widgets", "loader", &load)
        .await;
    let duplicate = harness.duplicate_nonterminal_run(&retained).await;
    harness.committed_chunk(&retained, &load, 0).await;

    let audit_before = harness.database.activation_audit_entries().len();
    harness
        .database
        .provision_policy_roles(successor.registry())
        .await;
    let planned = plan_verified_package(activation_request(
        &harness.database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
        true,
    ))
    .await
    .expect_err("plan identifies the legacy non-terminal run conflict");
    let diagnostic = format!("{planned:?} {planned}");
    assert!(
        diagnostic.contains("non-terminal import run"),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("bregctl data runs list"),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("bregctl data runs cancel"),
        "{diagnostic}"
    );
    assert_eq!(
        harness.database.activation_audit_entries().len(),
        audit_before,
        "plan is read-only and appends no activation audit"
    );
    assert_eq!(
        activation_state(&harness.database).await,
        ("ready".to_owned(), None, 1),
        "plan leaves the prior runtime serving with no maintenance target"
    );

    let applied = apply_verified_package(activation_request(
        &harness.database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
        false,
    ))
    .await
    .expect_err("apply repeats the conflict check before maintenance");
    assert_eq!(applied, planned, "plan and apply return the same refusal");
    assert_eq!(
        activation_state(&harness.database).await,
        ("ready".to_owned(), None, 1),
        "apply refuses before maintenance or a successor ledger row"
    );
    let activation_entries = harness.database.activation_audit_entries();
    assert_eq!(activation_entries.len(), audit_before + 2);
    assert_eq!(
        activation_entries.last().unwrap()["record"]["outcome"],
        "refused"
    );

    let owner_list = send(
        &harness.app,
        Method::GET,
        "/v1/records/widgets/ingestion-runs?accessProfile=loader",
        Value::Null,
    )
    .await;
    assert_eq!(owner_list.status(), StatusCode::OK);
    assert_eq!(
        body_json(owner_list).await["runs"]
            .as_array()
            .expect("owner run listing")
            .len(),
        2
    );
    let concealed_list = send_with_claims(
        &harness.app,
        Method::GET,
        "/v1/records/widgets/ingestion-runs?accessProfile=loader",
        Value::Null,
        claims_for("other-principal", "zone-a"),
    )
    .await;
    assert_eq!(concealed_list.status(), StatusCode::OK);
    assert!(body_json(concealed_list).await["runs"]
        .as_array()
        .expect("concealed run listing")
        .is_empty());
    let concealed_cancel = cancel_with_claims(
        &harness.app,
        &format!("/v1/records/widgets/ingestion-runs/{duplicate}/cancel?accessProfile=loader"),
        claims_for("other-principal", "zone-a"),
    )
    .await;
    assert_eq!(concealed_cancel.status(), StatusCode::NOT_FOUND);

    harness.cancelled_run(&duplicate).await;
    let retained_work = harness
        .database
        .admin
        .query_one(
            "SELECT status, committed_items
               FROM registry_internal.registry_ingestion_runs
              WHERE run_id = $1",
            &[&Uuid::parse_str(&retained).expect("retained run id")],
        )
        .await
        .expect("retained work reads");
    assert_eq!(
        (
            retained_work.get::<_, String>(0),
            retained_work.get::<_, i64>(1)
        ),
        ("open".to_owned(), 3)
    );
    assert_eq!(harness.run_count().await, 2, "recovery deletes no run");

    plan_verified_package(activation_request(
        &harness.database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
        true,
    ))
    .await
    .expect("one remaining non-terminal run admits the successor plan");
    let successor_identity = apply_verified_package(activation_request(
        &harness.database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
        false,
    ))
    .await
    .expect("authorized recovery admits the successor apply");
    assert_eq!(
        activation_state(&harness.database).await,
        ("ready".to_owned(), None, 2)
    );
    assert_eq!(
        successor_identity.package_digest,
        successor.package_digest()
    );
    harness.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exact_target_recovery_ignores_conflicts_discovered_after_maintenance_started() {
    let (initial, successor) = activation_packages().await;
    let harness = Harness::activated(&initial).await;
    let active = harness.identity.clone();
    harness.open("widget", "loader", 9, &[]).await;
    let load = plan("resume-conflict", 6);
    let retained = harness
        .created_run_for_active_package("widgets", "loader", &load)
        .await;

    let first_statement = &successor.manifest().migration_plan.statements[0].sql;
    harness
        .database
        .admin
        .batch_execute(first_statement)
        .await
        .expect("administrator injects the target column before apply");
    harness
        .database
        .provision_policy_roles(successor.registry())
        .await;
    apply_verified_package(activation_request(
        &harness.database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
        false,
    ))
    .await
    .expect_err("the injected target column interrupts the successor apply");
    assert_eq!(
        activation_state(&harness.database).await.0,
        "failed",
        "the exact target remains durably resumable"
    );

    harness.duplicate_nonterminal_run(&retained).await;
    let widget = &successor.registry().entities()["widget"];
    harness
        .database
        .admin
        .batch_execute(&format!(
            "ALTER TABLE registry_data.\"{}\" DROP COLUMN \"{}\"",
            widget.physical_table, widget.fields["note"].physical_name
        ))
        .await
        .expect("administrator repairs the injected DDL conflict");

    let recovered = apply_verified_package(activation_request(
        &harness.database,
        &successor,
        ApplyPrecondition::Successor { current: &active },
        false,
    ))
    .await
    .expect("the already-recorded exact target resumes despite the legacy run conflict");
    assert_eq!(recovered.package_digest, successor.package_digest());
    assert_eq!(
        activation_state(&harness.database).await,
        ("ready".to_owned(), None, 2)
    );
    harness.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_live_authority_run_conflicts_do_not_block_a_successor() {
    for authority_state in ["expired", "terminal"] {
        let (initial, successor) = activation_packages().await;
        let harness = Harness::activated(&initial).await;
        let active = harness.identity.clone();
        let authority = harness.open("widget", "loader", 9, &[]).await;
        let load = plan(&format!("{authority_state}-conflict"), 6);
        let retained = harness
            .created_run_for_active_package("widgets", "loader", &load)
            .await;
        harness.duplicate_nonterminal_run(&retained).await;
        match authority_state {
            "expired" => {
                harness
                    .database
                    .admin
                    .execute(
                        "UPDATE registry_internal.registry_import_authorities
                            SET opened_at = transaction_timestamp() - interval '2 hours',
                                expires_at = transaction_timestamp() - interval '1 hour'
                          WHERE authority_id = $1",
                        &[&authority.authority_id],
                    )
                    .await
                    .expect("legacy authority is expired but not yet settled");
            }
            "terminal" => {
                harness
                    .database
                    .admin
                    .execute(
                        "UPDATE registry_internal.registry_import_authorities
                            SET status = 'superseded', closed_at = transaction_timestamp()
                          WHERE authority_id = $1",
                        &[&authority.authority_id],
                    )
                    .await
                    .expect("legacy authority is already terminal");
            }
            _ => unreachable!("the test owns every authority state"),
        }

        harness
            .database
            .provision_policy_roles(successor.registry())
            .await;
        plan_verified_package(activation_request(
            &harness.database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
            true,
        ))
        .await
        .unwrap_or_else(|error| {
            panic!("{authority_state} authority history does not block planning: {error:?}")
        });
        let activated = apply_verified_package(activation_request(
            &harness.database,
            &successor,
            ApplyPrecondition::Successor { current: &active },
            false,
        ))
        .await
        .unwrap_or_else(|error| {
            panic!("{authority_state} authority history does not block apply: {error:?}")
        });
        assert_eq!(activated.package_digest, successor.package_digest());
        assert_eq!(harness.run_count().await, 2, "activation deletes no run");
        harness.database.cleanup().await;
    }
}

async fn activation_state(database: &TestDatabase) -> (String, Option<String>, i64) {
    let row = database
        .admin
        .query_one(
            "SELECT maintenance_status, maintenance_target_package_digest,
                    (SELECT count(*) FROM registry_internal.registry_migrations)
               FROM registry_internal.registry_state
              WHERE singleton",
            &[],
        )
        .await
        .expect("activation state reads");
    (row.get(0), row.get(1), row.get(2))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_racing_a_chunk_waits_for_it_and_stops_the_next() {
    let harness = Harness::create().await;
    let authority = harness.open("widget", "loader", 10, &[]).await;
    let load = plan("raced", 6);
    let run_id = harness.created_run("widgets", "loader", &load).await;

    // Hold the authority row lock from a second session, as an in-flight
    // chunk transaction would, and start the close behind it.
    let (holder, holder_task) = harness.database.connect_admin().await;
    holder
        .batch_execute("BEGIN")
        .await
        .expect("the holder opens a transaction");
    holder
        .execute(
            "SELECT 1 FROM registry_internal.registry_import_authorities
              WHERE authority_id = $1 FOR UPDATE",
            &[&authority.authority_id],
        )
        .await
        .expect("the holder locks the authority");
    let operator = harness.operator();
    let close = tokio::spawn(async move {
        operator
            .close(ImportAuthorityCloseRequest {
                authority_id: authority.authority_id,
                operator_reference: "operator-b",
                reason: "stop the load",
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!close.is_finished(), "the close waits for the row lock");
    assert_eq!(harness.authority(authority.authority_id).await.0, "open");
    holder
        .batch_execute("COMMIT")
        .await
        .expect("the holder releases the lock");
    holder_task.abort();
    let closed = close
        .await
        .expect("the close task joins")
        .expect("the close commits");
    assert_eq!(closed.status, ImportAuthorityStatus::Closed);
    harness.blocked_chunk(&run_id, &load, 0).await;
}

/// A restored copy carries every authority that was open when its backup was
/// taken, including one an operator closed afterwards. Adopting the copy
/// supersedes each open authority in the adopting transaction, so the copy
/// admits no import until an operator opens a new authority.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adopting_a_restored_copy_supersedes_every_open_authority() {
    let harness = Harness::create().await;
    let widget = harness.open("widget", "loader", 10, &[]).await;
    let gadget = harness.open("gadget", "loader", 10, &[]).await;
    harness.close(gadget.authority_id).await;
    harness.simulate_restored_copy().await;

    let adoption = harness
        .claims()
        .adopt()
        .await
        .expect("the operator adopts the copy");
    assert_eq!(
        adoption.superseded_import_authorities,
        [widget.authority_id],
        "the adoption names the authorities it superseded"
    );
    assert_eq!(harness.authority(widget.authority_id).await.0, "superseded");
    assert_eq!(harness.authority(gadget.authority_id).await.0, "closed");
    let transitions: Vec<Value> = harness
        .authority_records(widget.authority_id)
        .await
        .iter()
        .map(|record| record["transition"].clone())
        .collect();
    assert_eq!(transitions, [json!("opened"), json!("superseded")]);
    assert_eq!(
        harness.authority_records(gadget.authority_id).await.len(),
        2,
        "an authority already closed gains no record"
    );
    let adoptions: Vec<Value> = harness
        .database
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["schema"] == "breg-instance-claim-audit/v1")
        .collect();
    assert_eq!(adoptions.len(), 2, "one request and one response");
    assert_eq!(adoptions[0]["phase"], "request");
    assert_eq!(adoptions[1]["phase"], "response");
    assert_eq!(adoptions[0]["correlation"], adoptions[1]["correlation"]);
    assert_eq!(
        adoptions[1]["record"]["supersededImportAuthorities"],
        json!([widget.authority_id.to_string()])
    );
    harness
        .refused_run("widgets", "loader", &plan("after-restore", 1))
        .await;
}

/// An adoption that cannot take the migration lock another session holds
/// past the lock timeout reports it as held and supersedes nothing; the same
/// adoption succeeds once it releases.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adopting_under_a_held_migration_lock_is_reported_and_supersedes_nothing() {
    let harness = Harness::create().await;
    let widget = harness.open("widget", "loader", 10, &[]).await;
    harness.simulate_restored_copy().await;
    let (holder, holder_task) = harness.hold_migration_lock().await;

    assert_eq!(
        harness
            .claims()
            .adopt()
            .await
            .expect_err("adoption waits for the held lock"),
        InstanceClaimError::MigrationLockHeld
    );
    assert_eq!(harness.authority(widget.authority_id).await.0, "open");

    harness.release_migration_lock(holder).await;
    holder_task.abort();
    let adoption = harness
        .claims()
        .adopt()
        .await
        .expect("the operator adopts the copy once the lock releases");
    assert_eq!(
        adoption.superseded_import_authorities,
        [widget.authority_id]
    );
    let outcomes: Vec<Value> = harness
        .database
        .audit_entries()
        .into_iter()
        .filter(|entry| {
            entry["schema"] == "breg-instance-claim-audit/v1" && entry["phase"] == "response"
        })
        .map(|entry| entry["record"]["outcome"].clone())
        .collect();
    assert_eq!(outcomes.len(), 2, "each adoption is answered once");
    assert_eq!(outcomes[0], json!("failed"));
}

/// A physical restore (point-in-time recovery, a snapshot, a base backup)
/// keeps the system identifier and the database oid, so the claim still
/// names the restored database and an authority closed after the backup
/// point is open again. Adopting the database the claim already names is the
/// post-restore step: it raises the epoch and supersedes every open
/// authority, audited as a re-claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reclaiming_after_a_physical_restore_supersedes_every_reopened_authority() {
    let harness = Harness::create().await;
    let widget = harness.open("widget", "loader", 10, &[]).await;
    harness.close(widget.authority_id).await;
    // The restore brings back the row as it stood at the backup point.
    harness
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_import_authorities
                SET status = 'open', closed_at = NULL
              WHERE authority_id = $1",
            &[&widget.authority_id],
        )
        .await
        .expect("test simulates a physical restore");
    let claims = harness.claims();
    let restored = claims.status().await.expect("the claim reads");
    assert!(restored.matches, "a physical restore keeps the claim");

    let reclaim = claims
        .adopt()
        .await
        .expect("the operator re-claims the restored database");
    assert_eq!(reclaim.previous.map(|claim| claim.epoch), Some(1));
    assert_eq!(reclaim.current.epoch, 2);
    assert_eq!(reclaim.current.identity, restored.live);
    assert_eq!(reclaim.superseded_import_authorities, [widget.authority_id]);
    assert_eq!(harness.authority(widget.authority_id).await.0, "superseded");
    let transitions: Vec<Value> = harness
        .authority_records(widget.authority_id)
        .await
        .iter()
        .map(|record| record["transition"].clone())
        .collect();
    assert_eq!(
        transitions,
        [json!("opened"), json!("closed"), json!("superseded")]
    );
    let responses: Vec<Value> = harness
        .database
        .audit_entries()
        .into_iter()
        .filter(|entry| {
            entry["schema"] == "breg-instance-claim-audit/v1" && entry["phase"] == "response"
        })
        .map(|entry| entry["record"].clone())
        .collect();
    assert_eq!(responses.len(), 1, "one re-claim answers its request once");
    assert_eq!(responses[0]["outcome"], "committed");
    assert_eq!(responses[0]["event"], "reclaimed");
    assert_eq!(responses[0]["previous"]["epoch"], 1);
    assert_eq!(responses[0]["current"]["epoch"], 2);
    assert_eq!(
        responses[0]["supersededImportAuthorities"],
        json!([widget.authority_id.to_string()])
    );
    harness
        .refused_run("widgets", "loader", &plan("after-physical-restore", 1))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_claim_is_reported_and_adopting_records_a_fresh_one() {
    let harness = Harness::create().await;
    harness
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_state
                SET system_identifier = NULL, database_oid = NULL,
                    claimed_at = NULL, epoch = 0
              WHERE singleton",
            &[],
        )
        .await
        .expect("the owning role can remove the claim");
    let claims = harness.claims();

    let missing = claims
        .status()
        .await
        .expect("a missing claim still reports");
    assert_eq!(missing.claim, None);
    assert!(!missing.matches, "no claim names this database");

    let adoption = claims
        .adopt()
        .await
        .expect("the operator claims the database");
    assert_eq!(adoption.previous, None);
    assert_eq!(adoption.current.epoch, 1);
    assert_eq!(adoption.current.identity, missing.live);
    assert!(claims.status().await.expect("the claim reads").matches);
    let adoptions: Vec<(Value, Value)> = harness
        .database
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["schema"] == "breg-instance-claim-audit/v1")
        .map(|entry| (entry["phase"].clone(), entry["record"]["outcome"].clone()))
        .collect();
    assert_eq!(
        adoptions,
        [
            (json!("request"), Value::Null),
            (json!("response"), json!("committed")),
        ],
        "the adoption answers its request once"
    );
}

/// A state row that carries no claim beside committed history waits for an
/// operator to adopt the database: reinstalling the schema there records no
/// claim, so the database never claims itself outside an activation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reinstalling_the_schema_beside_committed_history_leaves_an_unclaimed_database_to_adopt() {
    let harness = Harness::create().await;
    harness.open("widget", "loader", 2, &[]).await;
    let load = plan("history", 2);
    let run_id = harness.created_run("widgets", "loader", &load).await;
    harness.committed_chunk(&run_id, &load, 0).await;
    let (migration, migration_task) = harness.database.connect_migration().await;
    migration
        .execute(
            "UPDATE registry_internal.registry_state
                SET system_identifier = NULL, database_oid = NULL,
                    claimed_at = NULL, epoch = 0
              WHERE singleton",
            &[],
        )
        .await
        .expect("the owning role can remove the claim");
    install_mutation_schema(&migration, &harness.database.runtime_role)
        .await
        .expect("the mutation schema installs again");
    let claims = harness.claims();

    let unclaimed = claims.status().await.expect("the claim table reads");
    assert_eq!(unclaimed.claim, None, "no claim is recorded beside history");
    assert!(!unclaimed.matches);

    let adoption = claims
        .adopt()
        .await
        .expect("the operator claims the database");
    assert_eq!(adoption.previous, None);
    assert_eq!(adoption.current.epoch, 1);
    install_mutation_schema(&migration, &harness.database.runtime_role)
        .await
        .expect("the mutation schema installs again");
    assert_eq!(
        claims
            .status()
            .await
            .expect("the claim reads")
            .claim
            .map(|claim| claim.epoch),
        Some(1),
        "a later install leaves the adopted claim in place"
    );
    drop(migration);
    migration_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runtime_role_cannot_rewrite_or_remove_the_instance_claim() {
    let harness = Harness::create().await;
    let (runtime, runtime_task) = harness.database.connect_admin().await;
    runtime
        .batch_execute(&format!(
            "SET ROLE \"{}\"",
            harness.database.runtime_role.as_str()
        ))
        .await
        .expect("the session takes the runtime role");
    let claimed: i64 = runtime
        .query_one(
            "SELECT epoch FROM registry_internal.registry_state WHERE singleton",
            &[],
        )
        .await
        .expect("the runtime role reads the claim")
        .get(0);
    assert_eq!(claimed, 1);
    for statement in [
        "UPDATE registry_internal.registry_state
            SET database_oid = (SELECT oid FROM pg_database WHERE datname = current_database())",
        "UPDATE registry_internal.registry_state SET epoch = epoch + 1",
        "UPDATE registry_internal.registry_state
            SET system_identifier = NULL, database_oid = NULL, claimed_at = NULL, epoch = 0",
        "DELETE FROM registry_internal.registry_state",
    ] {
        assert!(
            runtime.execute(statement, &[]).await.is_err(),
            "the runtime role cannot move its own claim: {statement}"
        );
    }
    drop(runtime);
    runtime_task.abort();
}
