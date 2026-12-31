// SPDX-License-Identifier: Apache-2.0

//! Service assembly: `documents serve` loads and checks the runtime
//! configuration and optional Session context keys, activates the mandate
//! check clients, confirms the database
//! answers over the runtime credential and that its activation ledger names
//! the deployed package for this deployment, opens the audit journal,
//! activates content storage and the content verifier, loads each token
//! issuer's signing keys, binds the
//! listener, suspends every version verified under another verifier
//! binding, and serves the HTTP surface beside the content verification
//! worker, the erasure worker, and the cleanup pass.
//!
//! Every step that can refuse a deployment runs before the listener binds,
//! so a mis-provisioned deployment never answers a request. The verifier
//! binding sweep runs after the bind, so a start that is refused never
//! suspends what an instance already serving released.
//!
//! An optional operator-private metrics listener binds beside the serving
//! listener, before either serves, and answers `/metrics` alone. The serving
//! listener never answers it. A metrics listener that fails or is slow to
//! drain never stops or delays the serving listener, and never changes the
//! exit status.
//!
//! On SIGTERM or SIGINT, `serve` stops accepting, finishes the requests it
//! is answering, and exits 0.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use clap::{Arg, Command};
use futures::future::BoxFuture;
use registry_documents_core::AccessProfiles;
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_config::{DeclaredPosture, PostureReport};
use registry_platform_dispatch::postgres::{DispatchWorker, Dispatcher, WorkerConfig};
use registry_platform_oidc::mandate::{InvalidMandateCheckConfig, MandateCheckRegistry};
use registry_platform_yaml::Report;
use thiserror::Error;
use tokio::sync::{watch, Notify};
use tracing_subscriber::filter::LevelFilter;

use crate::activation::{self, ActivationError, ApplyRequest};
use crate::audit::DocumentsAudit;
use crate::auth::DocumentsAuthenticator;
use crate::config::{
    check_runtime_file_with_posture, describe_secret_failure, startup_report_with_posture, Erasure,
    RuntimeConfig, RuntimeConfigError, DEFAULT_POSTURE,
};
use crate::content::{pinned_storage, ContentStorage, StorageError};
use crate::erasure::{
    cleanup_once, erasure_status, CleanupPass, ErasureStatus, ErasureStore, ErasureTransport,
    ORPHAN_MARGIN,
};
use crate::hooks::{
    ActivatedHooks, HookActivationError, HookDeliveryService, HookRuntimeIdentity, ScopedHook,
};
use crate::http::{metrics_router, router, DocumentRoutes, Readiness};
use crate::metrics::{count_requests, Metrics, MetricsState, Sampler, Worker};
use crate::package::{load_package, LoadedPackage, PackageLoadError};
use crate::service::{DocumentService, ServiceSettings};
use crate::store::{PostgresStore, StoreError};
use crate::transfer::{TransferBudget, TransferDeadline};
use crate::verification::{
    activate_verifier, dead_letters, dispatcher, job_table, replay, sweep_bindings, DeadLetter,
    Graces, OperatorReason, ReplayError, ReplayFailure, ReplayRefusal, Replayed, VerdictSource,
    VerificationStore, VerificationTransport,
};
use registry_platform_httpsec::refusal_detail::name_failed_check;

/// The most verification attempts one process runs at once.
const WORKER_CONCURRENCY: NonZeroUsize = match NonZeroUsize::new(4) {
    Some(value) => value,
    None => panic!("the worker concurrency is not zero"),
};

/// How long the verification worker waits after it finds no due job.
const WORKER_IDLE_POLL: Duration = Duration::from_secs(5);

/// The time between two cleanup passes.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// How long the metrics listener may take to drain after the runtime is
/// asked to stop. Past it the listener is closed and the overrun is logged.
const METRICS_SHUTDOWN_BOUND: Duration = Duration::from_secs(10);

#[must_use]
pub fn command() -> Command {
    Command::new("documents")
        .version(registry_platform_buildinfo::DISPLAY_VERSION)
        .about("Run the Registry Stack Document Store")
        .arg(
            Arg::new("runtime-config")
                .long("runtime-config")
                .value_name("ABSOLUTE_FILE")
                .help("Runtime configuration file")
                .required(true),
        )
        .arg(
            Arg::new("posture")
                .long("posture")
                .global(true)
                .value_name("POSTURE")
                .help("Declared posture: development or production. Unset means production."),
        )
        .subcommand_required(true)
        .subcommand(Command::new("serve").about("Run the Document Store HTTP service"))
}

/// The operational log level, read from `DOCUMENTS_LOG`. The variable
/// accepts exactly `error`, `warn`, or `info`, and the level applies to the
/// Document Store crates only. Any other value, including a tracing
/// directive that would enable a dependency's own debug or trace logging,
/// is refused rather than silently accepted.
pub fn operational_log_level(value: Option<&str>) -> Result<LevelFilter, RuntimeError> {
    registry_platform_config::logging::operational_log_level(value.unwrap_or("info"))
        .ok_or(RuntimeError::Logging)
}

/// Run the parsed command.
pub async fn run(
    matches: &clap::ArgMatches,
    declared: DeclaredPosture,
) -> Result<(), RuntimeError> {
    let path = matches
        .get_one::<String>("runtime-config")
        .ok_or(RuntimeError::Arguments)?;
    match matches.subcommand_name() {
        Some("serve") => {
            // Installed before anything is served, so a failure to install a
            // handler refuses startup.
            let shutdown =
                registry_platform_httpsec::shutdown_signal().map_err(RuntimeError::Signal)?;
            StartupInputs::load(path, declared)?
                .serve_until(shutdown)
                .await
        }
        _ => Err(RuntimeError::Arguments),
    }
}

/// The runtime configuration and package one start serves. Neither is read again
/// after [`Self::load`], so what a caller inspected here is what
/// [`Self::serve_until`] runs.
pub struct StartupInputs {
    config: RuntimeConfig,
    posture: PostureReport,
    package: LoadedPackage,
    held: bool,
}

impl StartupInputs {
    pub fn load(path: impl AsRef<Path>, declared: DeclaredPosture) -> Result<Self, RuntimeError> {
        let path = path.as_ref();
        let config = load_config(path, declared)?;
        let posture = config
            .posture
            .clone()
            .unwrap_or_else(|| PostureReport::new(declared));
        // An unusable secret provider or call-context key set is reported before
        // a refused package. A package that loads needs no secret here, so a
        // caller can inspect a deployment without them.
        let unusable_secrets = || -> Result<(), RuntimeError> {
            config.call_context_verifier(&Arc::new(config.secret_resolver()?))?;
            Ok(())
        };
        // The posture is reported once, also when the package is then refused.
        let package = load_package(&config)
            .map_err(RuntimeError::from)
            .and_then(|package| {
                check_against_project(path, &config, &package)?;
                Ok(package)
            })
            .map_err(|refusal| unusable_secrets().err().unwrap_or(refusal))
            .inspect_err(|_| posture.log_startup())?;
        Ok(Self {
            config,
            posture,
            package,
            held: false,
        })
    }

    #[must_use]
    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    #[must_use]
    pub fn package(&self) -> &LoadedPackage {
        &self.package
    }

    /// Serve without the work that sends or erases on its own, for a start
    /// after a restore: until a start without this, no content is verified, no
    /// hook is delivered, and nothing is erased, whatever `cleanup.erasure`
    /// says, nor is old hook metadata pruned. The API runs, and so does the
    /// cleanup pass, which then only expires uploads. A version verified under
    /// another verifier binding is still suspended at the start, and stays
    /// suspended until it is verified again. Deadlines keep running: the next
    /// ordinary start erases everything due by then, and a hook past its
    /// payload retention is never delivered.
    #[must_use]
    pub fn without_sending(mut self) -> Self {
        self.held = true;
        self
    }

    /// Whether [`Self::without_sending`] applies to this start.
    #[must_use]
    pub fn sending_held(&self) -> bool {
        self.held
    }

    /// Prepare the deployment and serve it until `shutdown` resolves, as
    /// [`Prepared::serve_until`] does.
    pub async fn serve_until(
        self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), RuntimeError> {
        prepare_with(self, None).await?.serve_until(shutdown).await
    }
}

/// The runtime document at `path`, or a refusal that reports every rule it
/// breaks, each at its position, rather than only the first.
fn load_config(path: &Path, declared: DeclaredPosture) -> Result<RuntimeConfig, RuntimeError> {
    RuntimeConfig::load_with_posture(path, declared).map_err(|error| {
        match startup_report_with_posture(path, &error, declared) {
            Some(report) => RuntimeError::ConfigurationRefused(report),
            None => RuntimeError::Config(error),
        }
    })
}

/// Refuse a runtime document at `path` that breaks a rule against the
/// project its package carries, such as a hook destination
/// `destinations.hooks` does not bind, with the report `documentsctl check
/// PROJECT --runtime-config FILE` gives for the same files: each finding at
/// its position.
fn check_against_project(
    path: &Path,
    config: &RuntimeConfig,
    package: &LoadedPackage,
) -> Result<(), RuntimeError> {
    let findings = config.project_findings(&package.project);
    if findings.is_empty() {
        return Ok(());
    }
    let report = check_runtime_file_with_posture(
        path,
        true,
        Some(&package.project),
        config.declared_posture(),
    )
    .report;
    Err(if report.is_empty() {
        RuntimeError::Config(RuntimeConfigError::Refused(findings))
    } else {
        RuntimeError::ConfigurationRefused(report)
    })
}

/// A runtime that passed every startup check and holds its bound listener.
pub struct Prepared {
    listener: tokio::net::TcpListener,
    routes: DocumentRoutes,
    dispatcher: Dispatcher<VerificationStore>,
    transport: Arc<VerificationTransport>,
    cleanup: Cleanup,
    hook_delivery: HookDeliveryService,
    #[cfg(feature = "postgres-test")]
    alternate_hook_delivery: HookDeliveryService,
    metrics: Arc<Metrics>,
    metrics_listener: Option<(tokio::net::TcpListener, axum::Router)>,
    held: bool,
    #[cfg(feature = "postgres-test")]
    sampler: Sampler,
}

/// What the erasure worker and the cleanup pass run over.
struct Cleanup {
    store: PostgresStore,
    storage: Arc<ContentStorage>,
    audit: DocumentsAudit,
    erasure: Erasure,
    orphan_age: Duration,
    hook_schema: String,
    /// Absent while sending is held.
    hook_horizon: Option<Duration>,
    dispatcher: Dispatcher<ErasureStore>,
    transport: Arc<ErasureTransport>,
    metrics: Arc<Metrics>,
}

impl Cleanup {
    async fn pass(&self) -> Result<CleanupPass, crate::erasure::CleanupError> {
        cleanup_once(
            &self.store,
            &self.storage,
            &self.audit,
            self.erasure,
            self.orphan_age,
            &self.hook_schema,
            self.hook_horizon,
        )
        .await
    }

    /// The erasure worker, only while erasure is active. The serving
    /// runtime and the test sweep both start it through here, so a paused
    /// deployment runs no erasure job, even one armed before the pause.
    fn worker_if_active(&self) -> Option<DispatchWorker<ErasureStore, ErasureTransport>> {
        (self.erasure == Erasure::Active).then(|| self.worker())
    }

    fn worker(&self) -> DispatchWorker<ErasureStore, ErasureTransport> {
        DispatchWorker::new(
            self.dispatcher.clone(),
            Arc::clone(&self.transport),
            WorkerConfig {
                concurrency: WORKER_CONCURRENCY,
                idle_poll: WORKER_IDLE_POLL,
            },
        )
    }

    /// A pass that left an orphaned object unconfirmed has not completed
    /// its work, so it is not a success.
    fn record_pass(&self, pass: &CleanupPass) {
        if pass.failed_orphans == 0 {
            self.metrics.record_worker_success(Worker::Cleanup);
        }
    }

    /// Run a cleanup pass every [`CLEANUP_INTERVAL`] until `stopped` is
    /// set. A failed pass is logged and the next one runs on schedule.
    async fn run(self: Arc<Self>, mut stopped: watch::Receiver<bool>) {
        loop {
            match self.pass().await {
                Ok(pass) if pass != CleanupPass::default() => {
                    self.record_pass(&pass);
                    tracing::info!(
                        expired_uploads = pass.expired_uploads,
                        armed_erasures = pass.armed_erasures,
                        erased_orphans = pass.erased_orphans,
                        failed_orphans = pass.failed_orphans,
                        pruned_hook_deliveries = pass.pruned_hook_deliveries,
                        "a cleanup pass finished"
                    );
                }
                Ok(_) => self.metrics.record_worker_success(Worker::Cleanup),
                Err(error) => {
                    tracing::error!(error = %error, "a cleanup pass failed; the next pass retries");
                }
            }
            tokio::select! {
                () = tokio::time::sleep(CLEANUP_INTERVAL) => {}
                changed = stopped.changed() => {
                    if changed.is_err() || *stopped.borrow() {
                        return;
                    }
                }
            }
        }
    }
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Prepared")
            .field("listener", &self.listener)
            .finish_non_exhaustive()
    }
}

/// Load and check the runtime document at `path` and the package it names,
/// confirm the database answers over the runtime credential, names this
/// package active for this deployment, and carries exactly this release's
/// schema, open the audit journal, activate content
/// storage and the verifier, and bind the listener.
pub async fn prepare(path: impl AsRef<Path>) -> Result<Prepared, RuntimeError> {
    prepare_with_posture(path, DEFAULT_POSTURE).await
}

/// Prepare a deployment under a posture already resolved by the caller.
pub async fn prepare_with_posture(
    path: impl AsRef<Path>,
    declared: DeclaredPosture,
) -> Result<Prepared, RuntimeError> {
    prepare_with(StartupInputs::load(path, declared)?, None).await
}

/// As [`prepare`], with the content verifier replaced by `verifier`, so a
/// suite can drive approval, rejection, and an unavailable verifier.
#[cfg(feature = "postgres-test")]
pub async fn prepare_with_verifier(
    path: impl AsRef<Path>,
    verifier: Arc<dyn VerdictSource>,
    declared: DeclaredPosture,
) -> Result<Prepared, RuntimeError> {
    prepare_with(StartupInputs::load(path, declared)?, Some(verifier)).await
}

async fn prepare_with(
    inputs: StartupInputs,
    verifier: Option<Arc<dyn VerdictSource>>,
) -> Result<Prepared, RuntimeError> {
    let StartupInputs {
        config,
        posture,
        package,
        held,
    } = inputs;
    posture.log_startup();
    let secrets = Arc::new(config.secret_resolver()?);
    let call_context = config.call_context_verifier(&secrets)?;
    let mandate_checks =
        MandateCheckRegistry::activate(&config.mandate_checks, &secrets, config.peer_policy())?;
    let store = runtime_store(&config, &secrets)?;
    store
        .ping()
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "runtime database connection",
            source,
        })?;
    let database_id = database_id(&config)?;
    activation::check_runtime(&store, &database_id, &package.digest).await?;
    let store = store.for_package(&database_id, &package.digest);
    let audit = open_audit(&config, &secrets, None).await?;
    let ceiling = config.storage.maximum_document_bytes();
    let storage = Arc::new(
        ContentStorage::activate(
            &config.storage,
            &database_id,
            Arc::clone(&secrets),
            config.peer_policy(),
        )
        .await
        .map_err(RuntimeError::Storage)?,
    );
    check_storage_pin(&store, &storage).await?;
    let verifier = match verifier {
        Some(verifier) => verifier,
        None => activate_verifier(
            &config.content_verification,
            config.development.as_ref(),
            ceiling,
            &secrets,
            config.peer_policy(),
        )
        .map_err(|error| RuntimeError::Verifier(error.to_string()))?,
    };
    let schema = store
        .current_schema()
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "schema lookup",
            source,
        })?;
    // Resolve and validate every hook destination, its signing material
    // included, before the listener binds, and name every retained delivery
    // whose captured recipient this deployment does not have. The worker
    // holds those back and sends the others, so they do not refuse startup.
    let peer_policy = config.peer_policy();
    let hooks = activate_hooks(
        &config,
        &package,
        &secrets,
        &database_id,
        schema.clone(),
        peer_policy,
    )?;
    let hook_delivery = hooks.delivery_service(store.clone(), audit.clone());
    for blocked in hook_delivery
        .blocked_destinations()
        .await
        .map_err(|_| RuntimeError::HookDelivery)?
    {
        blocked.warn();
    }
    #[cfg(feature = "postgres-test")]
    let alternate_hook_delivery = {
        let alternate_policy = match peer_policy {
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer => {
                registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer
            }
            registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer => {
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer
            }
        };
        activate_hooks(
            &config,
            &package,
            &secrets,
            &database_id,
            schema.clone(),
            alternate_policy,
        )?
        .delivery_service(store.clone(), audit.clone())
    };
    let sampler = Sampler::new(store.clone(), schema.clone());
    let jobs = job_table(&schema).map_err(|error| RuntimeError::Dispatch(error.to_string()))?;
    let erasure_dispatcher = crate::erasure::dispatcher(ErasureStore::new(
        store.clone(),
        schema.clone(),
        audit.clone(),
    ))
    .map_err(|error| RuntimeError::Dispatch(error.to_string()))?;
    let hook_schema = schema.clone();
    let dispatcher = dispatcher(VerificationStore::new(
        store.clone(),
        schema,
        audit.clone(),
        Graces::of(&package.project),
        hooks.clone(),
    ))
    .map_err(|error| RuntimeError::Dispatch(error.to_string()))?;
    let deadline = TransferDeadline::new(&config.transfers);
    let metrics = Arc::new(Metrics::default().with_sending_held(held));
    let cleanup = Cleanup {
        store: store.clone(),
        storage: Arc::clone(&storage),
        audit: audit.clone(),
        erasure: if held {
            Erasure::Paused
        } else {
            config.cleanup.erasure
        },
        orphan_age: deadline.for_length(ceiling) + ORPHAN_MARGIN,
        hook_schema,
        hook_horizon: (!held).then(|| hook_metadata_horizon(&config.retention)),
        dispatcher: erasure_dispatcher,
        transport: Arc::new(ErasureTransport::new(store.clone(), Arc::clone(&storage))),
        metrics: Arc::clone(&metrics),
    };
    let budget = TransferBudget::new(ceiling);
    let transport = Arc::new(VerificationTransport::new(
        store.clone(),
        Arc::clone(&storage),
        Arc::clone(&verifier),
        budget.clone(),
    ));
    let readiness = Readiness::Store {
        store: store.clone(),
        database_id,
        package_digest: package.digest.clone(),
        audit: audit.clone(),
    };
    let project = Arc::new(package.project);
    let sources = config.issuer_sources(&secrets, &project).await?;
    let authenticator = Arc::new(
        DocumentsAuthenticator::new(sources, AccessProfiles::new(&project))
            .map_err(|_| config.issuer_set_refusal())?
            .with_peer_policy(config.peer_policy())
            .with_call_context_verifier(call_context)
            .with_mandate_checks(mandate_checks),
    );
    let listener = tokio::net::TcpListener::bind(config.listener.bind.socket_addr())
        .await
        .map_err(RuntimeError::Listen)?;
    // Both sockets bind before either serves, so a metrics address already in
    // use refuses startup rather than leaving a runtime nobody can scrape.
    let metrics_listener = match &config.metrics_listener {
        Some(metrics_listener) => Some((
            tokio::net::TcpListener::bind(metrics_listener.bind.socket_addr())
                .await
                .map_err(RuntimeError::Listen)?,
            metrics_router(
                MetricsState {
                    metrics: Arc::clone(&metrics),
                    sampler: sampler.clone(),
                    budget: crate::metrics::SCRAPE_BUDGET,
                },
                posture.posture(),
            ),
        )),
        None => None,
    };
    // The sweep changes what the instances already serving release, so it
    // runs only once every step that could refuse this start has succeeded.
    let suspended = sweep_bindings(&store, verifier.binding_digest())
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "verifier binding sweep",
            source,
        })?;
    if suspended > 0 && held {
        tracing::warn!(
            suspended,
            "versions verified under another verifier binding were suspended for verification again, and stay suspended until an ordinary start"
        );
    } else if suspended > 0 {
        tracing::warn!(
            suspended,
            "versions verified under another verifier binding were suspended for verification again"
        );
    }
    let service = Arc::new(DocumentService::new(
        store,
        project,
        storage,
        jobs,
        audit,
        ServiceSettings {
            verifies_call_contexts: config.authentication.call_context.is_some(),
            recipient_issuers: config.accepted_issuers(),
            register_audiences: Arc::new(
                config
                    .mandate_checks
                    .into_iter()
                    .map(|(id, binding)| (id, binding.audience))
                    .collect(),
            ),
            verifier_binding: verifier.binding_digest().to_owned(),
            ceiling,
            budget,
            deadline,
            idempotency_days: config.retention.receipt_retention_days.get(),
        },
        hooks,
    ));
    Ok(Prepared {
        listener,
        routes: DocumentRoutes {
            posture,
            service,
            authenticator,
            readiness,
        },
        dispatcher,
        transport,
        cleanup,
        hook_delivery,
        #[cfg(feature = "postgres-test")]
        alternate_hook_delivery,
        metrics,
        metrics_listener,
        held,
        #[cfg(feature = "postgres-test")]
        sampler,
    })
}

/// The operator process name companion audit journals are written under.
const OPERATOR_PROCESS: &str = "documentsctl";

fn runtime_store(
    config: &RuntimeConfig,
    secrets: &registry_platform_config::SecretResolver,
) -> Result<PostgresStore, RuntimeError> {
    PostgresStore::connect_runtime_with_posture(
        &config.database.as_database_config(),
        config.database.pool.as_ref(),
        secrets,
        config.declared_posture().posture,
        config.development.as_ref(),
    )
    .map_err(|source| RuntimeError::Database {
        stage: "runtime database configuration",
        source,
    })
}

/// What `documentsctl apply` would change for the package `config` names,
/// read over the runtime credential in a read-only transaction. It writes
/// nothing.
pub async fn activation_plan(
    config: &RuntimeConfig,
) -> Result<activation::ActivationPlan, RuntimeError> {
    let package = load_package(config)?;
    let database_id = database_id(config)?;
    let secrets = config.secret_resolver()?;
    let store = runtime_store(config, &secrets)?;
    Ok(activation::plan(&store, &database_id, &package).await?)
}

/// The activation ledger and schema version, read over the runtime
/// credential in a read-only transaction.
pub async fn activation_status(
    config: &RuntimeConfig,
) -> Result<activation::ActivationStatus, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let store = runtime_store(config, &secrets)?;
    Ok(activation::status(&store).await?)
}

/// Apply the schema over the migration credential and record the package
/// `config` names as active, granting the runtime role what it serves with
/// when the two credentials are different roles. The package is loaded and
/// checked exactly as `serve` loads it, pinned digest included.
pub async fn apply_activation(
    config: &RuntimeConfig,
    request: &ApplyRequest,
) -> Result<activation::ActivationApplied, RuntimeError> {
    let package = load_package(config)?;
    let database_id = database_id(config)?;
    let secrets = config.secret_resolver()?;
    let runtime = runtime_store(config, &secrets)?;
    let runtime_role = runtime
        .current_user()
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "runtime role read",
            source,
        })?;
    let migration = PostgresStore::connect_migration_with_posture(
        &config.database.as_database_config(),
        &secrets,
        config.declared_posture().posture,
        config.development.as_ref(),
    )
    .map_err(|source| RuntimeError::Database {
        stage: "migration database configuration",
        source,
    })?;
    let audit = open_audit(config, &secrets, Some(OPERATOR_PROCESS)).await?;
    Ok(activation::apply(
        &migration,
        &runtime_role,
        &database_id,
        &package,
        request,
        &audit,
    )
    .await?)
}

/// The runtime store over a database the ledger names this package and
/// deployment active in, as `serve` would find it.
async fn activated_store(
    config: &RuntimeConfig,
    secrets: &registry_platform_config::SecretResolver,
) -> Result<PostgresStore, RuntimeError> {
    let package = load_package(config)?;
    let database_id = database_id(config)?;
    let store = runtime_store(config, secrets)?;
    activation::check_runtime(&store, &database_id, &package.digest).await?;
    Ok(store.for_package(&database_id, &package.digest))
}

/// An activated runtime connection for fault-injection suites, with the
/// same package identity checks and binding as the serving runtime.
#[cfg(feature = "postgres-test")]
pub async fn activated_store_for_test(
    config: &RuntimeConfig,
) -> Result<PostgresStore, RuntimeError> {
    activated_store(config, &config.secret_resolver()?).await
}

/// As [`activated_store_for_test`], with an explicit pool size bound so suites
/// can prove worker paths never perform nested checkouts from the same pool.
#[cfg(feature = "postgres-test")]
pub async fn activated_store_with_pool_size_for_test(
    config: &RuntimeConfig,
    max_size: usize,
) -> Result<PostgresStore, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let package = load_package(config)?;
    let database_id = database_id(config)?;
    let store = PostgresStore::connect_runtime_with_max_size(
        &config.database.as_database_config(),
        &secrets,
        config.declared_posture().posture,
        config.development.as_ref(),
        max_size,
    )
    .map_err(|source| RuntimeError::Database {
        stage: "runtime database configuration",
        source,
    })?;
    activation::check_runtime(&store, &database_id, &package.digest).await?;
    Ok(store.for_package(&database_id, &package.digest))
}

/// The oldest `limit` dead-lettered content verification jobs, read over
/// the runtime credential from an activated database.
pub async fn dead_lettered_verifications(
    config: &RuntimeConfig,
    limit: u16,
) -> Result<Vec<DeadLetter>, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let store = activated_store(config, &secrets).await?;
    dead_letters(&store, limit)
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "dead letter listing",
            source,
        })
}

/// Return the dead-lettered content verification job of `version_id` to
/// pending, when its generation is `expected_generation`. This is the host
/// path `documentsctl` takes with `--runtime-config`: it runs over the
/// runtime credential against an activated database, and the dispatcher
/// records the replay in the operator's companion audit journal before and
/// after it commits, naming `reason` in both entries. The HTTP operator
/// routes reach the same replay through
/// the served runtime instead. `path` is the file `config` was read from: a hook
/// destination `config` does not bind is refused at its position there, as
/// `serve` refuses it.
pub async fn replay_verification(
    path: &Path,
    config: &RuntimeConfig,
    version_id: uuid::Uuid,
    expected_generation: i64,
    reason: OperatorReason,
) -> Result<Replayed, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let store = activated_store(config, &secrets).await?;
    let schema = store
        .current_schema()
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "schema lookup",
            source,
        })?;
    let audit = open_audit(config, &secrets, Some(OPERATOR_PROCESS)).await?;
    let package = load_package(config)?;
    check_against_project(path, config, &package)?;
    let hooks = activate_hooks(
        config,
        &package,
        &secrets,
        &database_id(config)?,
        schema.clone(),
        config.peer_policy(),
    )?;
    let graces = Graces::of(&package.project);
    let verification = VerificationStore::new(store.clone(), schema, audit, graces, hooks)
        .with_replay_reason(reason);
    replay(&store, verification, version_id, expected_generation)
        .await
        .map_err(|error| match error {
            ReplayError::Refused(refusal) => RuntimeError::Replay(refusal),
            ReplayError::Failed(failure) => RuntimeError::ReplayFailed(failure),
            ReplayError::Store(source) => RuntimeError::Database {
                stage: "verification replay",
                source,
            },
            ReplayError::Dispatch(error) => RuntimeError::Dispatch(error.to_string()),
        })
}

/// The erasure setting and how many versions wait for erasure, read over
/// the runtime credential from an activated database.
pub async fn erasure_report(config: &RuntimeConfig) -> Result<ErasureStatus, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let store = activated_store(config, &secrets).await?;
    erasure_status(&store, config.cleanup.erasure)
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "erasure status",
            source,
        })
}

/// The oldest `limit` dead-lettered erasure jobs, read over the runtime
/// credential from an activated database.
pub async fn dead_lettered_erasures(
    config: &RuntimeConfig,
    limit: u16,
) -> Result<Vec<DeadLetter>, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let store = activated_store(config, &secrets).await?;
    crate::erasure::dead_letters(&store, limit)
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "erasure dead letter listing",
            source,
        })
}

/// Return the dead-lettered erasure job of `version_id` to pending, when
/// its generation is `expected_generation`, exactly as
/// [`replay_verification`] does for a content verification job. The sweep
/// never arms a second erasure job for the version, so this is the only
/// way its erasure runs again.
pub async fn replay_erasure(
    config: &RuntimeConfig,
    version_id: uuid::Uuid,
    expected_generation: i64,
    reason: OperatorReason,
) -> Result<Replayed, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let store = activated_store(config, &secrets).await?;
    let schema = store
        .current_schema()
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "schema lookup",
            source,
        })?;
    let audit = open_audit(config, &secrets, Some(OPERATOR_PROCESS)).await?;
    let erasure = ErasureStore::new(store.clone(), schema, audit).with_replay_reason(reason);
    crate::erasure::replay(&store, erasure, version_id, expected_generation)
        .await
        .map_err(|error| match error {
            ReplayError::Refused(refusal) => RuntimeError::ErasureReplay(refusal),
            ReplayError::Failed(failure) => RuntimeError::ErasureReplayFailed(failure),
            ReplayError::Store(source) => RuntimeError::Database {
                stage: "erasure replay",
                source,
            },
            ReplayError::Dispatch(error) => RuntimeError::Dispatch(error.to_string()),
        })
}

/// The hooks the deployed package declares, activated against the
/// destinations `config` binds and the database schema `schema`, after
/// every signing secret they name resolves.
pub fn activated_hooks(
    config: &RuntimeConfig,
    schema: String,
) -> Result<ActivatedHooks, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let package = load_package(config)?;
    activate_hooks(
        config,
        &package,
        &secrets,
        &database_id(config)?,
        schema,
        config.peer_policy(),
    )
}

fn activate_hooks(
    config: &RuntimeConfig,
    package: &LoadedPackage,
    secrets: &registry_platform_config::SecretResolver,
    database_id: &str,
    schema: String,
    peer_policy: registry_platform_httputil::PeerPolicy,
) -> Result<ActivatedHooks, RuntimeError> {
    Ok(ActivatedHooks::activate(
        &ScopedHook::of(&package.project),
        &config.destinations.hooks,
        secrets,
        HookRuntimeIdentity {
            project_id: package.project.project.id.as_str().to_owned(),
            package_digest: package.digest.clone(),
            database_id: database_id.to_owned(),
        },
        schema,
        Duration::from_secs(
            u64::from(config.retention.hook_payload_retention_days.get()) * 24 * 60 * 60,
        ),
        peer_policy,
    )?)
}

/// How long terminal hook delivery metadata is kept: at least the receipt
/// horizon and the hook payload replay window.
fn hook_metadata_horizon(retention: &crate::config::RetentionConfig) -> Duration {
    let days = retention
        .receipt_retention_days
        .get()
        .max(retention.hook_payload_retention_days.get());
    Duration::from_secs(u64::from(days) * 24 * 60 * 60)
}

/// The logical database id the runtime document names. A document without
/// one is refused with the findings that name the missing key.
fn database_id(config: &RuntimeConfig) -> Result<String, RuntimeError> {
    config
        .identity
        .as_ref()
        .map(|identity| identity.database_id.as_str().to_owned())
        .ok_or_else(|| RuntimeError::Config(RuntimeConfigError::Refused(config.findings())))
}

/// Open the audit journal the runtime document names, keyed by its audit
/// secret.
/// An operator command passes its own `process` name and writes to its
/// companion journal, so it never contends for the running service's
/// journal.
async fn open_audit(
    config: &RuntimeConfig,
    secrets: &registry_platform_config::SecretResolver,
    process: Option<&str>,
) -> Result<DocumentsAudit, RuntimeError> {
    let reference = config.audit.key.hash_key_ref.as_str();
    let secret = secrets.resolve(reference).map_err(|error| {
        RuntimeError::AuditSecret(describe_secret_failure(
            "audit.hashKeyRef",
            reference,
            &error,
        ))
    })?;
    let profile = AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        secret.expose_secret().to_vec(),
    ))
    .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?;
    let mut destination = config
        .audit
        .destination()
        .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?;
    if let Some(process) = process {
        destination = destination
            .for_process(process)
            .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?;
    }
    let writer = AuditWriter::open(destination, config.declared_posture().posture)
        .await
        .map_err(|error| RuntimeError::AuditJournal(error.operator_description()))?;
    Ok(DocumentsAudit::new(writer, profile.key_hasher()))
}

/// Refuse a start whose storage is not the one the deployment pinned at
/// its first write. A deployment that never wrote has no pin yet.
async fn check_storage_pin(
    store: &PostgresStore,
    storage: &ContentStorage,
) -> Result<(), RuntimeError> {
    let client = store
        .client()
        .await
        .map_err(|source| RuntimeError::Database {
            stage: "storage pin read",
            source,
        })?;
    let pinned = pinned_storage(&**client)
        .await
        .map_err(|error| RuntimeError::Storage(StorageError::Query(error)))?;
    match pinned {
        Some((backend, binding))
            if backend != storage.backend() || binding != storage.binding() =>
        {
            Err(RuntimeError::StorageBindingChanged)
        }
        _ => Ok(()),
    }
}

impl Prepared {
    /// The address the listener is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr, RuntimeError> {
        self.listener.local_addr().map_err(RuntimeError::Listen)
    }

    /// The address the metrics listener is bound to, when one is configured.
    pub fn metrics_addr(&self) -> Result<Option<SocketAddr>, RuntimeError> {
        self.metrics_listener
            .as_ref()
            .map(|(listener, _)| listener.local_addr().map_err(RuntimeError::Listen))
            .transpose()
    }

    /// The router the metrics listener serves, for tests that call it
    /// without a socket.
    pub fn metrics_app(&self) -> Option<axum::Router> {
        self.metrics_listener.as_ref().map(|(_, app)| app.clone())
    }

    /// The metrics router with each scrape's database reads bounded by
    /// `budget`, for tests that hold a lock the reads wait on.
    #[cfg(feature = "postgres-test")]
    pub fn metrics_app_within(&self, budget: Duration) -> axum::Router {
        metrics_router(
            MetricsState {
                metrics: Arc::clone(&self.metrics),
                sampler: self.sampler.clone(),
                budget,
            },
            self.routes.posture.posture(),
        )
    }

    /// The document operations this runtime serves.
    #[must_use]
    pub fn service(&self) -> Arc<DocumentService> {
        Arc::clone(&self.routes.service)
    }

    /// This runtime with its document routes writing to `audit`.
    #[cfg(feature = "postgres-test")]
    #[must_use]
    pub fn with_audit(mut self, audit: crate::audit::DocumentsAudit) -> Self {
        self.routes.readiness.watch_audit(audit.clone());
        self.routes.service = Arc::new(self.routes.service.with_audit(audit));
        self
    }

    /// This runtime with its document routes writing to the same journal,
    /// which refuses every entry whose record `refused` matches, so a suite
    /// can fail one entry an action writes and read every other.
    #[cfg(feature = "postgres-test")]
    #[must_use]
    pub fn refusing_audit_entries(self, refused: fn(&serde_json::Value) -> bool) -> Self {
        let audit = self.cleanup.audit.clone().refusing(refused);
        self.with_audit(audit)
    }

    /// This runtime serving under the posture `declared`, so a suite can see
    /// the answers of a posture it was not started under. Both the posture
    /// metadata, authenticator and outbound hook policy move together.
    #[cfg(feature = "postgres-test")]
    #[must_use]
    pub fn with_declared_posture(
        mut self,
        declared: registry_platform_config::DeclaredPosture,
    ) -> Self {
        let peer_policy = registry_platform_httputil::PeerPolicy::from_posture(declared.posture);
        if self.routes.posture.posture() != declared.posture {
            // Both workers use the original store and its database posture fence.
            std::mem::swap(&mut self.hook_delivery, &mut self.alternate_hook_delivery);
        }
        self.routes.posture = registry_platform_config::PostureReport::new(declared);
        self.routes.authenticator = Arc::new(
            (*self.routes.authenticator)
                .clone()
                .with_peer_policy(peer_policy),
        );
        self
    }

    /// The router this runtime serves, authentication included.
    pub fn router(&self) -> axum::Router {
        serving_app(self.routes.clone(), Arc::clone(&self.metrics))
    }

    /// Run every due content verification attempt now and return how many
    /// jobs moved.
    #[cfg(feature = "postgres-test")]
    pub async fn verify_due(&self) -> usize {
        let (_sender, shutdown) = watch::channel(false);
        self.worker().drain(&shutdown).await
    }

    /// Run one cleanup pass alone and return what it answered.
    #[cfg(feature = "postgres-test")]
    pub async fn cleanup_pass(&self) -> Result<CleanupPass, crate::erasure::CleanupError> {
        self.cleanup.pass().await
    }

    /// Run one cleanup pass and then every due erasure attempt, as the
    /// serving runtime would, and return the pass. Erasure attempts run only
    /// while erasure is active.
    #[cfg(feature = "postgres-test")]
    pub async fn sweep_due(&self) -> CleanupPass {
        let pass = self.cleanup_pass().await.expect("the cleanup pass runs");
        self.erase_due().await;
        pass
    }

    /// Drain already-armed erasures independently of the cleanup pass.
    #[cfg(feature = "postgres-test")]
    pub async fn erase_due(&self) -> usize {
        if let Some(worker) = self.cleanup.worker_if_active() {
            let (_sender, shutdown) = watch::channel(false);
            worker.drain(&shutdown).await
        } else {
            0
        }
    }

    /// Run one hook delivery pass now: claim the next due delivery, if
    /// any, attempt it, and record its outcome.
    #[cfg(feature = "postgres-test")]
    pub async fn deliver_hooks_once(
        &self,
    ) -> Result<
        registry_platform_hooks::delivery::DeliveryOutcome,
        registry_platform_hooks::delivery::DeliveryError,
    > {
        self.hook_delivery.deliver_once().await
    }

    /// Exercise the shared operator replay against a replay-enabled test delivery.
    #[cfg(feature = "postgres-test")]
    pub async fn replay_hook_for_test(
        &self,
        event_id: uuid::Uuid,
        compiled_delivery_id: &str,
        generation: i64,
    ) -> Result<i64, registry_platform_hooks::delivery::DeliveryError> {
        self.hook_delivery
            .replay(event_id, compiled_delivery_id, generation)
            .await
            .map_err(|_| registry_platform_hooks::delivery::DeliveryError::Unavailable)
    }

    /// One drain of the content verification worker per call, stopping
    /// early once `stopped` turns true.
    fn drain(&self, stopped: watch::Receiver<bool>) -> impl FnMut() -> BoxFuture<'static, ()> {
        let worker = Arc::new(self.worker());
        move || {
            let worker = Arc::clone(&worker);
            let stopped = stopped.clone();
            Box::pin(async move {
                worker.drain(&stopped).await;
            })
        }
    }

    fn worker(&self) -> DispatchWorker<VerificationStore, VerificationTransport> {
        DispatchWorker::new(
            self.dispatcher.clone(),
            Arc::clone(&self.transport),
            WorkerConfig {
                concurrency: WORKER_CONCURRENCY,
                idle_poll: WORKER_IDLE_POLL,
            },
        )
    }

    /// Serve until `shutdown` resolves, then finish the requests in flight
    /// and stop the verification worker, the hook delivery worker, the
    /// erasure worker, and the cleanup pass. A background task that ends
    /// while serving stops the runtime with [`RuntimeError::Stopped`].
    pub async fn serve_until(
        self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), RuntimeError> {
        if let Ok(address) = self.listener.local_addr() {
            tracing::info!(address = %address, "the Document Store is serving");
        }
        let (stop, stopped) = watch::channel(false);
        let mut tasks: Vec<(&'static str, BoxFuture<'static, ()>)> = vec![
            (
                "content verification worker",
                Box::pin(drain_until_stopped(
                    self.drain(stopped.clone()),
                    self.routes.service.verification_wake(),
                    WORKER_IDLE_POLL,
                    stopped.clone(),
                )),
            ),
            (
                "hook delivery worker",
                Box::pin(self.hook_delivery.worker().run(stopped.clone())),
            ),
        ];
        match self.cleanup.worker_if_active() {
            Some(erasure) => tasks.push(("erasure worker", Box::pin(erasure.run(stopped.clone())))),
            // The warning below names it with the rest of the held work.
            None if self.held => {}
            None => {
                tracing::warn!(
                    "cleanup.erasure is paused: no erasure runs and no orphaned object is erased until it is active again"
                );
            }
        }
        tasks.push((
            "cleanup pass",
            Box::pin(Arc::new(self.cleanup).run(stopped.clone())),
        ));
        // A list of what a held start runs, so other work waits by default.
        if self.held {
            let (running, waiting): (Vec<_>, Vec<_>) = tasks
                .into_iter()
                .partition(|(name, _)| *name == "cleanup pass");
            tasks = running;
            let mut waiting: Vec<_> = waiting.iter().map(|(name, _)| *name).collect();
            // These have no task of their own: the cleanup pass skips them.
            waiting.extend(["erasure worker", "orphan sweep", "hook metadata pruning"]);
            tracing::warn!(
                waiting = %waiting.join(", "),
                "the Document Store started without sending after a restore; this work does not run until an ordinary start"
            );
        }
        let names: Vec<_> = tasks.iter().map(|(name, _)| *name).collect();
        tracing::info!(workers = %names.join(", "), "Document Store background work");
        let tasks = tasks
            .into_iter()
            .map(|(name, task)| (name, tokio::spawn(task)))
            .collect();
        let metrics_task = self.metrics_listener.map(|(listener, app)| {
            tokio::spawn(serve_metrics_until_stopped(
                listener,
                app,
                stopped.clone(),
                METRICS_SHUTDOWN_BOUND,
            ))
        });
        let (listener, routes) = (self.listener, self.routes);
        let app = serving_app(routes, self.metrics);
        let served = async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(stop_requested(stopped))
                .await
                .map_err(RuntimeError::Listen)
        };
        let result = supervise(served, shutdown, stop, tasks).await;
        if let Some(metrics_task) = metrics_task {
            if let Err(error) = metrics_task.await {
                tracing::error!(error = %error, "the Document Store metrics listener stopped unexpectedly");
            }
        }
        result
    }
}

/// The serving router with every answered request counted under the route
/// template it matched. It never answers `/metrics`.
fn serving_app(routes: DocumentRoutes, metrics: Arc<Metrics>) -> axum::Router {
    let posture = routes.posture.posture();
    router(routes)
        .layer(axum::middleware::from_fn_with_state(
            metrics,
            count_requests,
        ))
        .layer(name_failed_check(posture))
}

/// Serve the metrics listener until `stopped` turns true, then give it
/// `bound` to drain. A listener that fails, or does not drain in time, is
/// logged and ends alone: it never stops the serving listener and never
/// changes the process's exit status.
async fn serve_metrics_until_stopped(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    stopped: watch::Receiver<bool>,
    bound: Duration,
) {
    let draining = stopped.clone();
    let served = async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(stop_requested(draining))
            .await
    };
    let overrun = async move {
        stop_requested(stopped).await;
        tokio::time::sleep(bound).await;
    };
    tokio::select! {
        result = served => {
            if let Err(error) = result {
                tracing::error!(error = %error, "the Document Store metrics listener failed");
            }
        }
        () = overrun => {
            tracing::warn!(
                bound_seconds = bound.as_secs_f64(),
                "the Document Store metrics listener did not drain in time and was closed"
            );
        }
    }
}

/// Run `drain` until `stopped` turns true or its sender closes. Between
/// drains it waits for `wake`, which an upload in this process signals
/// once its verification job is enqueued, or for `idle_poll`, which picks
/// up jobs enqueued by another instance or retried after a backoff. A
/// wake signalled while `drain` runs is kept, so the next drain follows
/// at once.
async fn drain_until_stopped<F, Fut>(
    mut drain: F,
    wake: Arc<Notify>,
    idle_poll: Duration,
    mut stopped: watch::Receiver<bool>,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    loop {
        if *stopped.borrow() {
            return;
        }
        drain().await;
        tokio::select! {
            changed = stopped.changed() => {
                if changed.is_err() || *stopped.borrow() {
                    return;
                }
            }
            () = wake.notified() => {}
            () = tokio::time::sleep(idle_poll) => {}
        }
    }
}

/// Resolve once `stopped` turns true. The sender outlives every listener,
/// so the channel closing is not a stop request.
async fn stop_requested(mut stopped: watch::Receiver<bool>) {
    if stopped.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Run `served` beside the background `tasks` until `shutdown` resolves,
/// the listener ends, or a task ends, then ask everything to stop through
/// `stop` and wait for it. Every task runs until it is asked to stop, so a
/// task that ends first, by returning or by panicking, has left the
/// runtime without work it promises: it is logged and the runtime stops
/// with [`RuntimeError::Stopped`] rather than serve without it.
async fn supervise(
    served: impl std::future::Future<Output = Result<(), RuntimeError>>,
    shutdown: impl std::future::Future<Output = ()>,
    stop: watch::Sender<bool>,
    tasks: Vec<(&'static str, tokio::task::JoinHandle<()>)>,
) -> Result<(), RuntimeError> {
    use futures::StreamExt as _;

    let mut tasks = tasks
        .into_iter()
        .map(|(task, handle)| async move { (task, handle.await) })
        .collect::<futures::stream::FuturesUnordered<_>>();
    tokio::pin!(served, shutdown);
    let mut listener = None;
    let mut stopped = None;
    tokio::select! {
        result = &mut served => listener = Some(result),
        () = &mut shutdown => {}
        Some((task, joined)) = tasks.next() => {
            match joined {
                Ok(()) => tracing::error!(task, "a Document Store background task ended while serving; stopping"),
                Err(error) => tracing::error!(task, error = %error, "a Document Store background task failed while serving; stopping"),
            }
            stopped = Some(task);
        }
    }
    stop.send_replace(true);
    let served = match listener {
        Some(result) => result,
        None => served.await,
    };
    while let Some((task, joined)) = tasks.next().await {
        if let Err(error) = joined {
            tracing::error!(task, error = %error, "a Document Store background task failed");
        }
    }
    match stopped {
        Some(task) => Err(RuntimeError::Stopped { task }),
        None => served,
    }
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    /// The database is not activated for this package and deployment, or
    /// an activation step was refused. A refusal of the activation state
    /// names its code, as a refused package does.
    #[error("{}", activation_message(.0))]
    Activation(#[from] ActivationError),
    /// A project hook or its deployment destination binding was refused.
    #[error(transparent)]
    HookActivation(#[from] HookActivationError),
    /// The retained hook deliveries could not be read, or one of them names
    /// a local handler, which the Document Store does not run.
    #[error("the retained hook deliveries could not be read, or one of them names a handler the Document Store does not run")]
    HookDelivery,
    /// An operator replay of a content verification job was refused.
    #[error("the content verification replay was refused: {0}")]
    Replay(ReplayRefusal),
    /// An operator replay of a content verification job did not finish.
    #[error("the content verification replay did not finish: {0}")]
    ReplayFailed(ReplayFailure),
    /// An operator replay of an erasure job was refused.
    #[error("the erasure replay was refused: {0}")]
    ErasureReplay(ReplayRefusal),
    /// An operator replay of an erasure job did not finish.
    #[error("the erasure replay did not finish: {0}")]
    ErasureReplayFailed(ReplayFailure),
    #[error("the documents command arguments are invalid")]
    Arguments,
    #[error("DOCUMENTS_LOG must be one of error, warn, or info")]
    Logging,
    #[error(transparent)]
    Config(#[from] RuntimeConfigError),
    /// A mandate check client could not be built after offline validation.
    #[error(transparent)]
    MandateChecks(#[from] InvalidMandateCheckConfig),
    /// The runtime document was refused, with every rule it breaks.
    #[error("the Document Store runtime configuration was refused\n{}", .0.render_human().trim_end())]
    ConfigurationRefused(Report),
    /// A database step of startup failed. The step is named because the
    /// remedies differ: a malformed credential and an unreachable server are
    /// different operator tasks.
    #[error("the Document Store {stage} failed: {source}")]
    Database {
        stage: &'static str,
        #[source]
        source: StoreError,
    },
    /// The deployed package was refused.
    #[error("the Document Store package was refused ({}): {}", .0.code(), .0)]
    Package(#[from] PackageLoadError),
    #[error("the Document Store listener could not bind or serve: {0}")]
    Listen(#[source] std::io::Error),
    /// A background task ended while the runtime was serving.
    #[error("the Document Store {task} stopped while serving")]
    Stopped { task: &'static str },
    #[error("the Document Store shutdown signal handler could not be installed: {0}")]
    Signal(#[source] std::io::Error),
    #[error("the Document Store audit key could not be read: {0}")]
    AuditSecret(String),
    #[error("the Document Store audit journal could not be opened: {0}")]
    AuditJournal(String),
    #[error("the Document Store content storage could not be activated: {0}")]
    Storage(#[source] StorageError),
    /// The configured storage is not the one the deployment pinned at its
    /// first write. Content is never read from or written to another
    /// backend, bucket, or scope.
    #[error(
        "the Document Store content storage is not the storage this deployment pinned at its first write"
    )]
    StorageBindingChanged,
    #[error("the Document Store content verifier could not be activated: {0}")]
    Verifier(String),
    #[error("the Document Store verification worker could not be configured: {0}")]
    Dispatch(String),
}

fn activation_message(error: &ActivationError) -> String {
    match error.code() {
        Some(code) => format!("the Document Store database was refused ({code}): {error}"),
        None => error.to_string(),
    }
}

#[cfg(test)]
mod peer_policy_tests {
    use super::*;
    use registry_platform_config::{Posture, PostureSource};
    use registry_platform_objectstore::{ObjectStoreError, Verdict, VerifierError};
    use sha2::{Digest, Sha256};

    #[tokio::test]
    async fn storage_and_verifier_follow_the_runtime_posture() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let app = axum::Router::new()
                .route(
                    "/v1/verify",
                    axum::routing::post(|| async {
                        (
                            [("registry-posture", "development")],
                            axum::Json(serde_json::json!({"verdict":"approved"})),
                        )
                    }),
                )
                .fallback(|| async {
                    (
                        [("registry-posture", "development")],
                        "<VersioningConfiguration></VersioningConfiguration>",
                    )
                });
            axum::serve(listener, app).await.unwrap();
        });
        let root = tempfile::tempdir().unwrap();
        for name in ["s3-access", "s3-key", "content-verifier-authorization"] {
            let path = root.path().join(name);
            std::fs::write(&path, "synthetic-credential").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let runtime = include_str!("../../../products/documents/examples/starter/runtime.example.yaml")
            .replace("/run/secrets/registry-documents", root.path().to_str().unwrap())
            .replace("https://scanner.example.test", &endpoint)
            .replace("  type: database\n  maximumDocumentBytes:", &format!(
                "  type: s3\n  url: {endpoint}\n  bucket: synthetic-documents\n  region: us-east-1\n  accessKeyIdRef: secret:file/s3-access\n  secretAccessKeyRef: secret:file/s3-key\n  maximumDocumentBytes:"
            ));
        let file = root.path().join("runtime.yaml");
        std::fs::write(&file, runtime).unwrap();
        let bytes = b"synthetic document".to_vec();
        let digest = hex::encode(Sha256::digest(&bytes));
        for posture in [Posture::Production, Posture::Development] {
            let config = RuntimeConfig::load_with_posture(
                &file,
                DeclaredPosture {
                    posture,
                    source: PostureSource::Flag,
                },
            )
            .unwrap();
            let secrets = Arc::new(config.secret_resolver().unwrap());
            let storage = ContentStorage::activate(
                &config.storage,
                "synthetic-documents",
                secrets.clone(),
                config.peer_policy(),
            )
            .await;
            let verifier = activate_verifier(
                &config.content_verification,
                config.development.as_ref(),
                config.storage.maximum_document_bytes(),
                &secrets,
                config.peer_policy(),
            )
            .unwrap();
            let verdict = verifier
                .verdict(&digest, "application/pdf", bytes.clone())
                .await;
            match posture {
                Posture::Production => {
                    assert!(
                        matches!(
                            storage,
                            Err(StorageError::Object(ObjectStoreError::DevelopmentPeer))
                        ),
                        "{storage:?}"
                    );
                    assert_eq!(verdict, Err(VerifierError::DevelopmentPeer));
                }
                Posture::Development => {
                    assert!(
                        matches!(storage, Ok(ContentStorage::S3 { .. })),
                        "{storage:?}"
                    );
                    assert_eq!(verdict, Ok(Verdict::Approved));
                }
            }
        }
        server.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_startup_activation_refusal_names_its_code() {
        for (error, code) in [
            (
                ActivationError::NotActivated,
                "documentsctl.activation.not-activated",
            ),
            (
                ActivationError::DatabaseIdMismatch,
                "documentsctl.activation.database-id-mismatch",
            ),
            (
                ActivationError::PackageNotActive,
                "documentsctl.activation.package-not-active",
            ),
            (
                ActivationError::RoleModeWeakened,
                "documentsctl.activation.role-mode-weakened",
            ),
            (
                ActivationError::GrantsStale,
                "documentsctl.activation.grants-stale",
            ),
            (
                ActivationError::LedgerUnreadable,
                "documentsctl.activation.ledger-unreadable",
            ),
        ] {
            let detail = error.to_string();
            let message = RuntimeError::Activation(error).to_string();
            assert_eq!(
                message,
                format!("the Document Store database was refused ({code}): {detail}")
            );
        }
    }

    /// A background task that runs until the runtime asks it to stop.
    fn until_stopped(mut stopped: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let _ = stopped.wait_for(|stop| *stop).await;
        })
    }

    /// A background task that ends while the runtime is serving stops the
    /// listener and the other tasks and ends the process with an error,
    /// rather than leaving it serving without the task.
    #[tokio::test]
    async fn a_background_task_that_ends_while_serving_stops_the_runtime() {
        let (stop, stopped) = watch::channel(false);
        let served = {
            let stopped = stopped.clone();
            async move {
                stop_requested(stopped).await;
                Ok(())
            }
        };
        let survivor = until_stopped(stopped.clone());
        let survivor_done = survivor.abort_handle();
        let result = supervise(
            served,
            std::future::pending(),
            stop,
            vec![
                ("content verification worker", survivor),
                ("erasure worker", tokio::spawn(async {})),
            ],
        )
        .await;
        assert!(
            matches!(
                result,
                Err(RuntimeError::Stopped {
                    task: "erasure worker"
                })
            ),
            "{result:?}"
        );
        assert!(survivor_done.is_finished());
    }

    /// Shutdown stops every background task and answers the listener's
    /// own outcome.
    #[tokio::test]
    async fn shutdown_stops_every_background_task() {
        let (stop, stopped) = watch::channel(false);
        let served = {
            let stopped = stopped.clone();
            async move {
                stop_requested(stopped).await;
                Ok(())
            }
        };
        let worker = until_stopped(stopped.clone());
        let worker_done = worker.abort_handle();
        let result = supervise(
            served,
            std::future::ready(()),
            stop,
            vec![("content verification worker", worker)],
        )
        .await;
        assert!(result.is_ok(), "{result:?}");
        assert!(worker_done.is_finished());
    }

    /// The verification loop over a drain that reports each run on a
    /// channel, under paused time. The runtime advances the paused clock
    /// only when every task waits, so a drain reached before
    /// [`WORKER_IDLE_POLL`] has elapsed was not reached by the idle poll.
    fn counted_loop(
        wake: &Arc<Notify>,
    ) -> (
        tokio::sync::mpsc::UnboundedReceiver<()>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (drained, drains) = tokio::sync::mpsc::unbounded_channel();
        let (stop, stopped) = watch::channel(false);
        let worker = tokio::spawn(drain_until_stopped(
            move || {
                let drained = drained.clone();
                async move {
                    drained.send(()).unwrap();
                }
            },
            Arc::clone(wake),
            WORKER_IDLE_POLL,
            stopped,
        ));
        (drains, stop, worker)
    }

    /// An upload in this process wakes the verification worker at once;
    /// without a wake it drains again only after the idle poll, which is
    /// how it finds work another instance enqueued.
    #[tokio::test(start_paused = true)]
    async fn a_wake_runs_the_verification_worker_before_its_idle_poll() {
        let wake = Arc::new(Notify::new());
        let (mut drains, stop, worker) = counted_loop(&wake);
        let started = tokio::time::Instant::now();
        drains.recv().await.unwrap();

        wake.notify_one();
        drains.recv().await.unwrap();
        assert!(
            started.elapsed() < WORKER_IDLE_POLL,
            "the wake waited {:?}",
            started.elapsed()
        );

        drains.recv().await.unwrap();
        assert!(started.elapsed() >= WORKER_IDLE_POLL);

        stop.send_replace(true);
        worker.await.unwrap();
    }

    /// A wake that arrives while the worker drains is kept, so the job it
    /// announces is run by the next drain rather than after the idle poll.
    #[tokio::test(start_paused = true)]
    async fn a_wake_during_a_drain_is_not_lost() {
        let wake = Arc::new(Notify::new());
        wake.notify_one();
        let (mut drains, stop, worker) = counted_loop(&wake);
        let started = tokio::time::Instant::now();
        drains.recv().await.unwrap();
        drains.recv().await.unwrap();
        assert!(
            started.elapsed() < WORKER_IDLE_POLL,
            "the wake waited {:?}",
            started.elapsed()
        );
        stop.send_replace(true);
        worker.await.unwrap();
    }

    #[test]
    fn the_log_level_is_one_of_three_words() {
        assert_eq!(operational_log_level(None).unwrap(), LevelFilter::INFO);
        assert_eq!(
            operational_log_level(Some("warn")).unwrap(),
            LevelFilter::WARN
        );
        assert_eq!(
            operational_log_level(Some("error")).unwrap(),
            LevelFilter::ERROR
        );
        for refused in ["debug", "trace", "registry_documents=debug", ""] {
            assert!(matches!(
                operational_log_level(Some(refused)),
                Err(RuntimeError::Logging)
            ));
        }
    }

    #[test]
    fn serve_requires_a_runtime_configuration() {
        assert!(command()
            .try_get_matches_from(["documents", "serve"])
            .is_err());
        assert!(command()
            .try_get_matches_from(["documents", "--runtime-config", "/etc/documents.yaml"])
            .is_err());
        let matches = command()
            .try_get_matches_from([
                "documents",
                "--runtime-config",
                "/etc/documents.yaml",
                "serve",
            ])
            .unwrap();
        assert_eq!(matches.subcommand_name(), Some("serve"));
    }

    /// A document without `identity.databaseId` is a configuration
    /// refusal that names the missing key, never an argument error.
    #[test]
    fn a_missing_database_id_is_a_configuration_refusal() {
        let mut config = RuntimeConfig::loader()
            .parse_str::<RuntimeConfig>(crate::config::tests::STARTER_RUNTIME, |_| None)
            .unwrap()
            .config;
        assert_eq!(
            database_id(&config).unwrap(),
            "registry-documents-production"
        );
        config.identity = None;
        let error = database_id(&config).unwrap_err();
        assert!(
            matches!(
                &error,
                RuntimeError::Config(RuntimeConfigError::Refused(findings))
                    if findings.iter().any(|finding| finding.code == "documents.runtime.missing-identity")
            ),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains("identity.databaseId is required"),
            "{error}"
        );
    }

    #[test]
    fn serve_accepts_posture_in_both_positions() {
        for args in [
            [
                "documents",
                "--runtime-config",
                "/runtime.yaml",
                "--posture",
                "development",
                "serve",
            ],
            [
                "documents",
                "--runtime-config",
                "/runtime.yaml",
                "serve",
                "--posture",
                "development",
            ],
        ] {
            let parsed = command().try_get_matches_from(args).unwrap();
            assert_eq!(
                parsed.get_one::<String>("posture").map(String::as_str),
                Some("development")
            );
        }
    }

    #[test]
    fn the_command_tree_is_well_formed() {
        command().debug_assert();
    }

    #[tokio::test]
    async fn startup_refuses_a_malformed_call_context_key_set_before_loading_the_package() {
        use registry_platform_oidc::call_context::CallContextVerifierConfigError;

        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let root = directory.path().to_str().unwrap();
        let path = directory.path().join("runtime.yaml");
        let text = crate::config::tests::STARTER_RUNTIME
            .replace("/run/secrets/registry-documents", root)
            .replace(
                "/srv/registry-documents/package",
                &format!("{root}/package"),
            );
        // Without a context block startup proceeds to the missing package.
        std::fs::write(&path, &text).unwrap();
        assert!(matches!(
            prepare(&path).await,
            Err(RuntimeError::Package(_))
        ));

        std::fs::write(directory.path().join("context-jwks"), "malformed-canary").unwrap();
        let configured = text.replace(
            "authentication:\n",
            "authentication:
  callContext:
    trustDomain: https://session.example.test
    jwksSource:
      type: static
      documentRef: secret:file/context-jwks
",
        );
        std::fs::write(&path, configured).unwrap();
        let error = prepare(&path).await.unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::Config(RuntimeConfigError::CallContext(
                CallContextVerifierConfigError::KeySet(_)
            ))
        ));
        let diagnostic = format!("{error} {error:?}");
        assert!(diagnostic.contains("authentication.callContext.jwksSource.documentRef"));
        assert!(!diagnostic.contains("malformed-canary"));
        assert!(!diagnostic.contains(root));
    }

    #[tokio::test]
    async fn a_refused_document_reports_every_finding_before_anything_binds() {
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let path = directory.path().join("runtime.yaml");
        let text = crate::config::tests::STARTER_RUNTIME
            .replace(
                "  # The one database this deployment owns.\n  databaseId: registry-documents-production\n",
                "",
            )
            .replace("identity:\n", "")
            .replace(
                "allowedClients: [civil-registry-app, citizen-portal, case-portal, partner-portal, operations-console]",
                "allowedClients: unrestricted",
            );
        std::fs::write(&path, text).unwrap();
        let error = prepare(&path).await.unwrap_err();
        let RuntimeError::ConfigurationRefused(report) = error else {
            panic!("a configuration refusal, got {error}");
        };
        let rendered = report.render_human();
        assert!(
            rendered.contains("documents.runtime.missing-identity"),
            "{rendered}"
        );
        assert!(
            rendered.contains("documents.runtime.allowed-clients-required"),
            "{rendered}"
        );
    }

    /// A scrape that hangs holds the metrics listener open past the stop
    /// signal. The listener is closed at the bound, the overrun is not an
    /// error, and the call returns so the process can exit cleanly.
    #[tokio::test]
    async fn a_metrics_listener_that_will_not_drain_is_closed_at_its_bound() {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let entered = Arc::new(Notify::new());
        let reached = Arc::clone(&entered);
        let app = axum::Router::new().route(
            "/hang",
            axum::routing::get(move || async move {
                reached.notify_one();
                std::future::pending::<&'static str>().await
            }),
        );
        let (stop, stopped) = watch::channel(false);
        let server = tokio::spawn(serve_metrics_until_stopped(
            listener,
            app,
            stopped,
            Duration::from_millis(200),
        ));
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET /hang HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        entered.notified().await;

        stop.send(true).unwrap();
        let started = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the listener is closed at its bound")
            .expect("an overrun does not panic the task");
        assert!(started.elapsed() >= Duration::from_millis(150));
    }
}
