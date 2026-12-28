// SPDX-License-Identifier: Apache-2.0

//! Real loopback HTTP for SDK tests using the owning database fixtures.
//!
//! These fixtures supply already-verified claims at the same seam as their
//! in-process router tests. Authentication itself is covered by the signed
//! package and mock-IdP journey in `pilot_acceptance_harness`.

use axum::{Extension, Router};
use registry_breg::api::VerifiedRequestClaims;
use registry_breg::event_destination::ActivatedEventDestinationRegistry;
use registry_breg::CompiledRegistry;
use registry_breg_client::{BaseRegistryClient, BaseRegistryClientConfig};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_hooks::{EnvelopeLimits, HookEnvelope};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

use super::postgres_harness::TestDatabase;
use registry_breg::api::{HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture};
use registry_breg::cursor::CursorCodec;
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema, ExpectedRegistryIdentity,
    PostgresRecordMutationService, PostgresRecordReadService, PostgresRevisionReadService,
    PostgresSnapshotReadService, RegistryLockKey, RegistryStateTestIdentity,
};
use registry_platform_audit::AuditProfile;
use zeroize::Zeroizing;

pub struct ClientHttp {
    pub client: BaseRegistryClient,
    pub base_url: String,
    task: JoinHandle<()>,
}

impl ClientHttp {
    pub async fn start(router: Router, claims: VerifiedRequestClaims) -> Self {
        Self::listen(router.layer(Extension(claims))).await
    }

    pub async fn listen(app: Router) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("SDK fixture binds a private loopback listener");
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("SDK fixture HTTP server serves the real router");
        });
        let config = BaseRegistryClientConfig::new_without_peer_policy(base_url.parse().unwrap());
        let client = BaseRegistryClient::new(config).expect("loopback SDK config is valid");
        Self {
            client,
            base_url,
            task,
        }
    }
}

impl Drop for ClientHttp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The existing test database lifecycle with all ordinary BREG HTTP services.
/// Fixtures still own their compiled model and their verified claims.
pub struct ClientFixture {
    pub database: TestDatabase,
    pub registry: Arc<registry_breg::CompiledRegistry>,
    pub identity: ExpectedRegistryIdentity,
    pub http: ClientHttp,
    pub mutations: Arc<PostgresRecordMutationService>,
    pub pool: registry_breg::postgres::RuntimePool,
    pub audit_capture: registry_breg::audit::test_support::AuditCapture,
    service: Arc<HttpService>,
}

impl ClientFixture {
    /// Reuse the installed native services with a real token authenticator in
    /// cross-product journeys; each caller still receives its own profile.
    pub fn service(&self) -> Arc<HttpService> {
        Arc::clone(&self.service)
    }

    pub async fn start(
        registry: registry_breg::CompiledRegistry,
        claims: VerifiedRequestClaims,
    ) -> Self {
        Self::start_with_mutations(registry, claims, |mutations| mutations).await
    }

    pub async fn start_with_mutations(
        registry: registry_breg::CompiledRegistry,
        claims: VerifiedRequestClaims,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        Self::start_with_pool(registry, claims, 8, configure).await
    }

    /// The same services with record reads and writes bound to one
    /// attachment storage, as startup binds them. `configure` adds the rest
    /// of the mutation setup.
    pub async fn start_with_attachment_storage(
        registry: registry_breg::CompiledRegistry,
        claims: VerifiedRequestClaims,
        storage: registry_breg::attachment_storage::AttachmentStorage,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        let mutation_storage = storage.clone();
        let database = TestDatabase::create(8).await;
        Self::start_with_services(registry, claims, database, storage, None, move |mutations| {
            configure(mutations.with_attachment_storage(mutation_storage))
        })
        .await
    }

    /// The same services over a runtime pool of `pool_size` connections, for
    /// proving that one request never holds two pooled connections at once.
    pub async fn start_with_pool(
        registry: registry_breg::CompiledRegistry,
        claims: VerifiedRequestClaims,
        pool_size: usize,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        let database = TestDatabase::create(pool_size).await;
        Self::start_on_database(registry, claims, database, configure).await
    }

    /// The same services over a new, empty `database`.
    #[allow(dead_code)] // Only the pool exhaustion tests bring their own.
    pub async fn start_on_database(
        registry: registry_breg::CompiledRegistry,
        claims: VerifiedRequestClaims,
        database: TestDatabase,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        Self::start_with_services(
            registry,
            claims,
            database,
            registry_breg::attachment_storage::AttachmentStorage::Database,
            None,
            configure,
        )
        .await
    }

    /// Serve the same ordinary HTTP services over an already activated
    /// database and real package identity.
    pub async fn from_activated(
        database: TestDatabase,
        registry: registry_breg::CompiledRegistry,
        identity: ExpectedRegistryIdentity,
        claims: VerifiedRequestClaims,
    ) -> Self {
        Self::from_activated_with_services(
            database,
            Arc::new(registry),
            identity,
            claims,
            registry_breg::attachment_storage::AttachmentStorage::Database,
            None,
            |mutations| mutations,
        )
        .await
    }

    /// The same, with `configure` adding the rest of the mutation setup.
    pub async fn from_activated_with_mutations(
        database: TestDatabase,
        registry: registry_breg::CompiledRegistry,
        identity: ExpectedRegistryIdentity,
        claims: VerifiedRequestClaims,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        Self::from_activated_with_services(
            database,
            Arc::new(registry),
            identity,
            claims,
            registry_breg::attachment_storage::AttachmentStorage::Database,
            None,
            configure,
        )
        .await
    }

    pub async fn observing(
        registry: CompiledRegistry,
        claims: VerifiedRequestClaims,
        name: &str,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        let destinations = Arc::new(destination(&registry, name));
        Self::start_with_services(
            registry,
            claims,
            8,
            registry_breg::attachment_storage::AttachmentStorage::Database,
            Some(destinations),
            configure,
        )
        .await
    }

    pub async fn committed_events(&self) -> Vec<HookEnvelope> {
        self.database
            .admin
            .query(
                "SELECT o.payload FROM registry_internal.registry_outbox AS o
            JOIN registry_internal.registry_webhook_deliveries AS d ON d.event_id=o.event_id
            ORDER BY o.outbox_id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| {
                HookEnvelope::from_canonical_bytes(
                    &row.get::<_, Vec<u8>>(0),
                    &EnvelopeLimits::default(),
                )
                .unwrap()
            })
            .collect()
    }
    async fn start_with_services(
        registry: registry_breg::CompiledRegistry,
        claims: VerifiedRequestClaims,
        database: TestDatabase,
        read_storage: registry_breg::attachment_storage::AttachmentStorage,
        destinations: Option<Arc<ActivatedEventDestinationRegistry>>,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        assert!(
            !registry.ddl().requires_postgis,
            "spatial SDK tests use SpatialHarness"
        );
        if registry.ddl().requires_btree_gist {
            database
                .admin
                .batch_execute("CREATE EXTENSION btree_gist")
                .await
                .unwrap();
        }
        let registry = Arc::new(registry);
        database.provision_policy_roles(&registry).await;
        let (mut migration, migration_task) = database.connect_migration().await;
        let tx = migration.transaction().await.unwrap();
        install_compiled_schema(&tx, &registry, &database.runtime_role)
            .await
            .unwrap();
        let identity = initialize_compiled_registry_state_for_test(
            &tx,
            &database.runtime_role,
            &registry,
            RegistryStateTestIdentity {
                package_id: registry.registry_id(),
                database_id: "client-capability-database",
                label: "client-capability-package-1",
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        drop(migration);
        migration_task.abort();
        Self::from_activated_with_services(
            database,
            registry,
            identity,
            claims,
            read_storage,
            destinations,
            configure,
        )
        .await
    }

    async fn from_activated_with_services(
        database: TestDatabase,
        registry: Arc<registry_breg::CompiledRegistry>,
        identity: ExpectedRegistryIdentity,
        claims: VerifiedRequestClaims,
        read_storage: registry_breg::attachment_storage::AttachmentStorage,
        destinations: Option<Arc<ActivatedEventDestinationRegistry>>,
        configure: impl FnOnce(PostgresRecordMutationService) -> PostgresRecordMutationService,
    ) -> Self {
        let pool = database.runtime_config.build_pool().unwrap();
        let lock_key = RegistryLockKey::derive(registry.registry_id()).unwrap();
        let (audit, audit_capture) = registry_breg::audit::test_support::capturing(
            AuditProfile::production_from_secret_bytes(vec![0x61; 32].into()).unwrap(),
        );
        let cursors = Arc::new(
            CursorCodec::new(Zeroizing::new(vec![0x62; 32]), Duration::from_secs(300)).unwrap(),
        );
        let records = PostgresRecordReadService::new(
            pool.clone(),
            registry.clone(),
            identity.clone(),
            lock_key,
            Duration::from_secs(2),
            audit.clone(),
            cursors.clone(),
        )
        .with_attachment_storage(read_storage);
        let mutations = Arc::new(configure(
            PostgresRecordMutationService::new_with_event_destinations(
                pool.clone(),
                registry.clone(),
                identity.clone(),
                "client-capability-test",
                lock_key,
                Duration::from_secs(2),
                audit.clone(),
                destinations,
            ),
        ));
        let revisions = PostgresRevisionReadService::new(
            pool.clone(),
            registry.clone(),
            identity.clone(),
            lock_key,
            Duration::from_secs(2),
            audit.clone(),
        );
        let snapshots = PostgresSnapshotReadService::new(
            pool.clone(),
            registry.clone(),
            identity.clone(),
            lock_key,
            Duration::from_secs(2),
            audit.clone(),
            cursors.clone(),
        );
        let statistics = if registry.statistical_datasets().is_empty() {
            None
        } else {
            Some(Arc::new(
                registry_breg::postgres::PostgresStatisticsService::new(
                    pool.clone(),
                    registry.clone(),
                    identity.clone(),
                    lock_key,
                    Duration::from_secs(5),
                    audit,
                ),
            ))
        };
        let mut service = HttpService::new(
            registry.clone(),
            ReadRuntimeIdentity {
                package_revision: identity.activation_id.clone(),
                schema_fingerprint: identity.schema_fingerprint.clone(),
            },
            Arc::new(records),
            Arc::new(Ready),
            cursors,
        )
        .with_postgres_mutations(Arc::clone(&mutations))
        .with_postgres_revisions(Arc::new(revisions))
        .with_snapshots(Arc::new(snapshots));
        if let Some(statistics) = statistics {
            service = service.with_statistics(statistics);
        }
        let service = Arc::new(service);
        let http = ClientHttp::start(registry_breg::api::router(service.clone()), claims).await;
        Self {
            database,
            registry,
            identity,
            http,
            mutations,
            pool,
            audit_capture,
            service,
        }
    }

    /// Serve the same services to another verified principal, for journeys
    /// that need a second caller over one database.
    pub async fn client_for(&self, claims: VerifiedRequestClaims) -> ClientHttp {
        ClientHttp::start(registry_breg::api::router(self.service.clone()), claims).await
    }

    pub async fn client_with_mutations(
        &self,
        claims: VerifiedRequestClaims,
        mutations: PostgresRecordMutationService,
    ) -> ClientHttp {
        let service = Arc::new(
            (*self.service)
                .clone()
                .with_postgres_mutations(Arc::new(mutations)),
        );
        ClientHttp::start(registry_breg::api::router(service), claims).await
    }

    pub async fn finish(self) {
        drop(self.http);
        self.database.cleanup().await;
    }
}

struct Ready;

impl ReadinessProbe for Ready {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn destination(registry: &CompiledRegistry, name: &str) -> ActivatedEventDestinationRegistry {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let key = directory.path().join("notices");
    std::fs::write(&key, hex::encode([0x4bu8; 32])).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = include_str!("../../../../products/breg/examples/minimal/runtime.example.yaml")
        .replace("/var/lib/breg/secrets", directory.path().to_str().unwrap());
    let config = format!(
        "{config}
destinations:
  hooks:
    {name}:
      origin: https://events.example.test/
      path: /records
      networkProfile: production-https
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/notices
      classificationCeiling: restricted
      deliveryCeilings:
        attemptTimeoutMilliseconds: 2000
        maximumAttempts: 2
"
    );
    registry_breg::runtime_config::parse_runtime_config(
        &config,
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        },
    )
    .unwrap()
    .activate_event_destinations(registry)
    .unwrap()
}
