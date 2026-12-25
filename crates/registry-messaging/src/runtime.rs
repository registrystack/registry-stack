// SPDX-License-Identifier: Apache-2.0

//! Service assembly: `messaging serve` loads the configuration and
//! the package, checks the store and shared activation ledger, opens the audit
//! writer with its keyed-reference secret, and serves the public listener beside the optional
//! operator-private metrics listener.
//!
//! The runtime serves only the database identity and package the ledger names
//! active, under the role boundary that activation recorded. A changed
//! package is refused until `messagingctl apply` records it and the runtime
//! restarts.
//!
//! Every step that can refuse a deployment runs before either listener
//! binds, so a mis-provisioned deployment never answers a request.
//!
//! Beside the listeners, `serve` runs the dispatch worker, which sends
//! accepted messages through the transports registered for their
//! providers, the direct audit writer, and the retention sweep, which erases what the retention
//! periods say has expired. Any one of them stopping is a runtime failure,
//! as a listener stopping is.
//!
//! On SIGTERM or SIGINT, `serve` shuts down gracefully: the worker stops
//! claiming messages and finishes the sends it has in flight, the sweep
//! finishes the batch it is erasing and starts no other, and both listeners stop accepting and
//! finish the requests they are answering. The process then exits 0.

use registry_platform_config::DeclaredPosture;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use clap::{Arg, Command};
use registry_messaging_core::AccessProfiles;
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_config::{ProtectedSecret, SecretResolver};
use registry_platform_dispatch::postgres::{DispatchWorker, WorkerConfig};
use registry_platform_oidc::call_context::CallContextVerifier;
use registry_platform_yaml::Report;
use serde::Serialize;
use thiserror::Error;
use tracing_subscriber::filter::LevelFilter;

use crate::activation::{self, ActivationError, ApplyRequest};
use crate::audit::MessagingAudit;
use crate::auth::MessagingAuthenticator;
use crate::config::{
    describe_secret_failure, startup_report, RetentionConfig, RuntimeConfig, RuntimeConfigError,
};
use crate::dispatch::{dispatcher, MessageDispatcher, MessageSender, Transports};
use crate::http::{metrics_router, router, HttpState, Readiness};
use crate::limits::{CallbackLimits, CallerLimits, CALLBACK_BURST, CALLBACK_REQUESTS_PER_MINUTE};
use crate::messages::{MessageReader, MessageService, MessageStore};
use crate::metrics::Metrics;
use crate::package::LoadedPackage;
use crate::providers::{activate_providers, ProviderActivationError};
use crate::retention::{
    erase_expired, RetentionActor, RetentionError, RetentionReport, RetentionSweep, SWEEP_INTERVAL,
};
use crate::store::{PostgresStore, StoreError};

/// The event the audit writer records when a runtime starts serving.
const RUNTIME_STARTED_EVENT: &str = "messaging.runtime.started";

/// The most sends the worker runs at once.
const WORKER_CONCURRENCY: NonZeroUsize = NonZeroUsize::new(8).expect("eight is not zero");

/// How long the worker waits after a pass finds no due message.
const WORKER_IDLE_POLL: Duration = Duration::from_secs(1);

#[must_use]
pub fn command() -> Command {
    Command::new("messaging")
        .version(registry_platform_buildinfo::DISPLAY_VERSION)
        .about("Run and maintain Registry Messaging")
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
        .subcommand(Command::new("serve").about("Run the Messaging HTTP service"))
}

/// The operational log level, read from `MESSAGING_LOG`. The variable
/// accepts exactly `error`, `warn`, or `info`, and the level applies to the
/// Messaging crates only. Any other value, including a tracing directive
/// that would enable a dependency's own debug or trace logging, is refused
/// rather than silently accepted.
pub fn operational_log_level(value: Option<&str>) -> Result<LevelFilter, RuntimeError> {
    match value.unwrap_or("info") {
        "error" => Ok(LevelFilter::ERROR),
        "warn" => Ok(LevelFilter::WARN),
        "info" => Ok(LevelFilter::INFO),
        _ => Err(RuntimeError::Logging),
    }
}

/// Run the parsed command. `serve` sends through `transports`, the
/// transport registered for each provider id, beside the transport it
/// activates for each provider the runtime configuration connects.
pub async fn run(
    matches: &clap::ArgMatches,
    declared: DeclaredPosture,
    transports: Transports,
) -> Result<(), RuntimeError> {
    let path = matches
        .get_one::<String>("runtime-config")
        .ok_or(RuntimeError::Arguments)?;
    match matches.subcommand_name() {
        Some("serve") => {
            // Installed before anything is served, so a failure to install a
            // handler refuses startup rather than leaving a runtime that a
            // stop signal would end with sends in flight.
            let shutdown =
                registry_platform_httpsec::shutdown_signal().map_err(RuntimeError::Signal)?;
            serve_from_path_until(path, declared, transports, shutdown).await
        }
        _ => Err(RuntimeError::Arguments),
    }
}

/// The runtime document at `path`, or a refusal that reports every rule it
/// breaks, each at its position, rather than only the first.
fn load_config(path: &Path, declared: DeclaredPosture) -> Result<RuntimeConfig, RuntimeError> {
    RuntimeConfig::load(path, declared).map_err(|error| {
        match startup_report(path, &error, declared) {
            Some(report) => RuntimeError::ConfigurationRefused(report),
            None => RuntimeError::Config(error),
        }
    })
}

/// Name the provisioning or startup act a store failure happened in.
fn database_step(stage: &'static str) -> impl Fn(StoreError) -> RuntimeError {
    move |source| match source {
        StoreError::DatabaseTransport(error) => RuntimeError::DatabaseTransport(error),

        source => RuntimeError::Database { stage, source },
    }
}

#[cfg(feature = "postgres-test")]
pub async fn migrate_from_path(path: impl AsRef<Path>) -> Result<(), RuntimeError> {
    let config = load_config(path.as_ref(), crate::config::DEFAULT_POSTURE)?;
    let secrets = config.secret_resolver()?;
    let store = PostgresStore::connect_migration(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("migration database configuration"))?;
    store
        .migrate()
        .await
        .map_err(database_step("schema migration"))?;
    Ok(())
}

/// What applying the package on disk would change in the ledger, and
/// whether this call recorded it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageApply {
    /// The digest of the package on disk.
    pub package_digest: String,
    /// The digest the ledger named active, if any: for a recorded
    /// package, the one it replaced, read under the ledger lock.
    pub active_digest: Option<String>,
    pub change: PackageChange,
    /// Whether this call recorded the package in the ledger.
    pub applied: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageChange {
    /// The ledger already names this package active.
    None,
    /// Recording the package makes it the one the runtime serves after its
    /// next restart.
    Activate,
}

/// Compare the package on disk with the ledger, and with `apply` record it
/// as active. The package is loaded and checked exactly as `serve` loads it,
/// pinned digest included, and the ledger is reached with the migration
/// credential. A running runtime keeps serving its package until restarted.
pub async fn apply_package(
    config: &RuntimeConfig,
    apply: bool,
) -> Result<PackageApply, RuntimeError> {
    let loaded = config.load_package()?;
    let secrets = config.secret_resolver()?;
    let package_digest = loaded.package.digest().to_owned();
    let runtime = PostgresStore::connect_runtime_maintenance(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("runtime database configuration"))?;
    let plan = activation::plan(
        &runtime,
        config.database_id(),
        &package_digest,
        config.posture_report().posture(),
    )
    .await?;
    let active_digest = plan.active_digest.clone();
    let change = if plan.change == activation::ActivationChange::None {
        PackageChange::None
    } else {
        PackageChange::Activate
    };
    let applied = if apply && change == PackageChange::Activate {
        apply_activation(config, &ApplyRequest::default())
            .await?
            .recorded
    } else {
        false
    };
    Ok(PackageApply {
        package_digest,
        active_digest,
        change,
        applied,
    })
}

pub async fn activation_plan(
    config: &RuntimeConfig,
) -> Result<activation::ActivationPlan, RuntimeError> {
    let loaded = config.load_package()?;
    let secrets = config.secret_resolver()?;
    let store = PostgresStore::connect_runtime_maintenance(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("runtime database configuration"))?;
    Ok(activation::plan(
        &store,
        config.database_id(),
        loaded.package.digest(),
        config.posture_report().posture(),
    )
    .await?)
}

pub async fn activation_status(
    config: &RuntimeConfig,
) -> Result<activation::ActivationStatus, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let store = PostgresStore::connect_runtime_maintenance(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("runtime database configuration"))?;
    Ok(activation::status(&store).await?)
}

pub async fn apply_activation(
    config: &RuntimeConfig,
    request: &ApplyRequest,
) -> Result<activation::ActivationApplied, RuntimeError> {
    let loaded = config.load_package()?;
    let secrets = config.secret_resolver()?;
    let runtime = PostgresStore::connect_runtime_maintenance(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("runtime database configuration"))?;
    let runtime_role = runtime
        .current_user()
        .await
        .map_err(database_step("runtime role read"))?;
    let migration = PostgresStore::connect_migration(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("migration database configuration"))?;
    let audit = open_audit(config, &secrets, Some("messagingctl")).await?;
    Ok(activation::apply(
        &migration,
        &runtime_role,
        config.database_id(),
        loaded.package.digest(),
        request,
        &audit,
        config.posture_report().posture(),
    )
    .await?)
}

/// Read-only access for `messagingctl messages list`, `show`, and action
/// previews, reached with the runtime credential. It opens no audit writer
/// and exposes no mutating operation.
pub async fn message_reader(config: &RuntimeConfig) -> Result<MessageReader, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let store = PostgresStore::connect_runtime_maintenance(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("runtime database configuration"))?;
    store
        .ready()
        .await
        .map_err(database_step("schema readiness check"))?;
    Ok(MessageReader::new(store))
}

/// The message store used only for applied `messagingctl messages` actions,
/// reached with the runtime credential. It sends nothing: its dispatcher has
/// no transport, and every transition writes directly to the companion audit
/// destination for the operator process.
pub async fn message_store(config: &RuntimeConfig) -> Result<MessageStore, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let audit = Arc::new(open_audit(config, &secrets, Some("messagingctl")).await?);
    let store = PostgresStore::connect_runtime_maintenance(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("runtime database configuration"))?;
    store
        .ready()
        .await
        .map_err(database_step("schema readiness check"))?;
    let schema = store
        .current_schema()
        .await
        .map_err(database_step("schema lookup"))?;
    let dispatcher = dispatcher(
        store.clone(),
        &schema,
        Arc::new(Transports::new()),
        Arc::clone(&audit),
    )
    .map_err(|error| RuntimeError::Dispatch(error.to_string()))?;
    Ok(MessageStore::new(store, dispatcher, audit))
}

/// Count what expired by `before` under the configured retention, and with
/// `apply` erase it, as the operator tool. The store is reached with the
/// migration credential, like `apply_package`, so an operator can erase
/// with the runtime stopped; the run takes the same lock the runtime's
/// sweep takes, so the two never interleave.
pub async fn erase_expired_as_operator(
    config: &RuntimeConfig,
    before: std::time::SystemTime,
    apply: bool,
) -> Result<RetentionReport, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let audit = if apply {
        Some(open_audit(config, &secrets, Some("messagingctl")).await?)
    } else {
        None
    };
    let store = PostgresStore::connect_migration(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("migration database configuration"))?;
    store
        .ready()
        .await
        .map_err(database_step("schema readiness check"))?;
    erase_expired(
        &store,
        audit.as_ref(),
        config.retention,
        Some(before),
        apply,
        RetentionActor::OperatorTool,
    )
    .await
    .map_err(|error| match error {
        RetentionError::Store(source) => RuntimeError::Database {
            stage: "retention run",
            source,
        },
        RetentionError::OutcomeUnknown(source) => RuntimeError::OutcomeUnknown {
            stage: "retention batch",
            source: StoreError::Query(source),
        },
        RetentionError::AuditUnconfirmed => RuntimeError::AuditUnconfirmed {
            action: "retention batch",
            detail: "the audit destination refused the outcome record".to_owned(),
        },
        refused => RuntimeError::Retention(refused),
    })
}

pub async fn serve_from_path(
    path: impl AsRef<Path>,
    declared: DeclaredPosture,
    transports: Transports,
) -> Result<(), RuntimeError> {
    serve_from_path_until(path, declared, transports, std::future::pending()).await
}

/// Serve as [`serve_from_path`] until `shutdown` resolves, then shut down
/// gracefully, as [`Listeners::serve_until`] does.
///
/// # Errors
///
/// As [`serve_from_path`].
pub async fn serve_from_path_until(
    path: impl AsRef<Path>,
    declared: DeclaredPosture,
    transports: Transports,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), RuntimeError> {
    StartupInputs::load(path, declared)?
        .serve_until(transports, shutdown)
        .await
}

/// The runtime configuration and package one start serves. Neither is read again
/// after [`Self::load`], so what a caller inspected here is what
/// [`Self::serve_until`] runs.
pub struct StartupInputs {
    config: RuntimeConfig,
    package: LoadedPackage,
    held: bool,
}

impl StartupInputs {
    pub fn load(path: impl AsRef<Path>, declared: DeclaredPosture) -> Result<Self, RuntimeError> {
        let config = load_config(path.as_ref(), declared)?;
        // The posture is reported once, also when the package is then refused.
        let package = config
            .load_package()
            .inspect_err(|_| config.posture_report().log_startup())?;
        Ok(Self {
            config,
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

    /// Serve without the dispatch worker and the retention sweep, for a start
    /// after a restore: no message is sent, retried, expired or recovered from
    /// a lapsed lease, and nothing is erased, until a start without this. The
    /// API runs, and deadlines keep running: the next ordinary start expires a
    /// message whose `expiresAt` passed meanwhile.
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

    /// Serve until `shutdown` resolves, then shut down gracefully, as
    /// [`Listeners::serve_until`] does.
    pub async fn serve_until(
        self,
        transports: Transports,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Result<(), RuntimeError> {
        let Self {
            config,
            package,
            held,
        } = self;
        config.posture_report().log_startup();
        let listeners = Listeners::bind(&config).await?;
        let app = assemble_package(&config, package, transports, held).await?;
        tracing::info!(
            listener = %config.listener.bind.socket_addr(),
            metrics_listener = config.metrics_listener.is_some(),
            "serving Registry Messaging"
        );
        listeners.serve_until(app, shutdown).await
    }
}

/// The assembled service: the routers both listeners serve, and the
/// dispatch worker and retention sweep that run beside them.
pub struct Assembled {
    public: axum::Router,
    metrics: axum::Router,
    /// Absent while sending is held.
    worker: Option<DispatchWorker<crate::dispatch::MessageDispatchStore, MessageSender>>,
    /// Absent while sending is held.
    retention: Option<RetentionSweep>,
}

impl Assembled {
    /// The background work of this service by name, each with whether it runs.
    /// A new field does not compile until it is judged here: work that sends,
    /// retries, expires or erases messages does not run while sending is held.
    fn background_work(&self) -> [(&'static str, bool); 2] {
        let Self {
            public: _,
            metrics: _,
            worker,
            retention,
        } = self;
        [
            ("retention sweep", retention.is_some()),
            ("dispatch worker", worker.is_some()),
        ]
    }
}

/// Load the access-token issuers and the independent Session key set once at startup.
pub(crate) async fn build_authenticator(
    config: &RuntimeConfig,
    secrets: &SecretResolver,
    profiles: &AccessProfiles,
) -> Result<MessagingAuthenticator, RuntimeConfigError> {
    let call_context = config
        .authentication
        .call_context
        .as_ref()
        .map(|context| CallContextVerifier::from_config(context, secrets))
        .transpose()?;
    let sources = config.issuer_sources(secrets, profiles).await?;
    let peer_policy = match config.posture_report().posture() {
        registry_platform_config::Posture::Production => {
            registry_platform_oidc::PeerPolicy::RefuseDevelopmentPeer
        }
        registry_platform_config::Posture::Development => {
            registry_platform_oidc::PeerPolicy::AcceptDevelopmentPeer
        }
    };
    Ok(MessagingAuthenticator::new(sources, profiles.clone())
        .map_err(|error| RuntimeConfigError::from_issuer_set(&error))?
        .with_peer_policy(peer_policy)
        .with_call_context_verifier(call_context))
}

/// Build everything `serve` needs from a checked configuration: the
/// package the ledger names active, the store, every configured provider
/// activated into `transports` with its callback receiver, the
/// authenticator, direct audit writer, and dispatcher, then record the start.
pub async fn assemble(
    config: &RuntimeConfig,
    transports: Transports,
) -> Result<Assembled, RuntimeError> {
    assemble_package(config, config.load_package()?, transports, false).await
}

async fn assemble_package(
    config: &RuntimeConfig,
    loaded: LoadedPackage,
    transports: Transports,
    held: bool,
) -> Result<Assembled, RuntimeError> {
    let secrets = config.secret_resolver()?;
    let store = PostgresStore::connect_runtime(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
        config.database.pool.as_ref(),
    )
    .map_err(database_step("runtime database configuration"))?;
    activation::check_runtime(
        &store,
        config.database_id(),
        loaded.package.digest(),
        config.posture_report().posture(),
    )
    .await?;

    let mut transports = transports;
    let callbacks = Arc::new(activate_providers(
        config,
        &loaded,
        &secrets,
        &mut transports,
    )?);

    let authenticator =
        Arc::new(build_authenticator(config, &secrets, loaded.package.access_profiles()).await?);

    let audit_secret = resolve_audit_secret(&secrets, config.audit.key.hash_key_ref.as_str())?;
    let audit_profile = AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        audit_secret.expose_secret().to_vec(),
    ))
    .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?;
    let writer = AuditWriter::open(
        config.audit.destination()?,
        config.posture_report().posture(),
    )
    .await
    .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?;
    let audit = Arc::new(MessagingAudit::new(writer, audit_profile.key_hasher()));
    let schema = store
        .current_schema()
        .await
        .map_err(database_step("schema lookup"))?;
    let transports = Arc::new(transports);
    let dispatcher: MessageDispatcher = dispatcher(
        store.clone(),
        &schema,
        Arc::clone(&transports),
        Arc::clone(&audit),
    )
    .map_err(|error| RuntimeError::Dispatch(error.to_string()))?;
    let metrics = Arc::new(Metrics::default().with_sending_held(held));
    let worker = (!held).then(|| {
        DispatchWorker::new(
            dispatcher.clone(),
            Arc::new(MessageSender::new(
                dispatcher.clone(),
                transports,
                Arc::clone(&metrics),
            )),
            WorkerConfig {
                concurrency: WORKER_CONCURRENCY,
                idle_poll: WORKER_IDLE_POLL,
            },
        )
    });
    let messages = MessageService::new(
        MessageStore::new(store.clone(), dispatcher, Arc::clone(&audit)),
        Arc::clone(&audit),
        config.retention,
        loaded.receipt_providers(),
    );
    audit
        .append_background(
            serde_json::to_value(RuntimeStarted::new(
                config.retention,
                loaded.package.digest().to_owned(),
                held,
            ))
            .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?,
        )
        .await
        .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?;

    let limits = Arc::new(
        CallerLimits::new(loaded.package.access_profiles())
            .map_err(|error| RuntimeError::Limits(error.to_string()))?,
    );
    let callback_limits = Arc::new(
        CallbackLimits::new(CALLBACK_REQUESTS_PER_MINUTE, CALLBACK_BURST)
            .map_err(|error| RuntimeError::Limits(error.to_string()))?,
    );
    Ok(Assembled {
        public: router(HttpState {
            posture: config.posture_report().clone(),
            authenticator,
            readiness: Readiness::Store {
                store: store.clone(),
                database_id: config.database_id().to_owned(),
                package_digest: loaded.package.digest().to_owned(),
                audit: Arc::clone(&audit),
            },
            metrics: Arc::clone(&metrics),
            limits,
            package: Arc::new(loaded.package),
            audit: Arc::clone(&audit),
            messages: Some(Arc::new(messages)),
            callbacks,
            callback_limits,
        }),
        metrics: metrics_router(
            Arc::clone(&metrics),
            Some(store.clone()),
            config.posture_report().posture(),
        ),
        worker,
        retention: (!held).then(|| RetentionSweep::new(store, audit, config.retention, metrics)),
    })
}

/// The bound sockets. Both bind before the service is assembled, so a
/// configured address that is already taken is refused before anything is
/// written to the audit destination.
pub struct Listeners {
    public: tokio::net::TcpListener,
    metrics: Option<tokio::net::TcpListener>,
}

impl Listeners {
    pub async fn bind(config: &RuntimeConfig) -> Result<Self, RuntimeError> {
        let public = tokio::net::TcpListener::bind(config.listener.bind.socket_addr())
            .await
            .map_err(|source| RuntimeError::Listen {
                listener: "listener",
                source,
            })?;
        let metrics = match &config.metrics_listener {
            Some(metrics) => Some(
                tokio::net::TcpListener::bind(metrics.bind.socket_addr())
                    .await
                    .map_err(|source| RuntimeError::Listen {
                        listener: "metricsListener",
                        source,
                    })?,
            ),
            None => None,
        };
        Ok(Self { public, metrics })
    }

    /// Serve both listeners beside the worker and the
    /// retention sweep until any of them stops. Each one stopping is a
    /// failure: a runtime that answers requests but not its operator's
    /// metrics, or accepts messages it no longer sends, audits, or erases,
    /// is not the deployment that was configured.
    pub async fn serve(self, app: Assembled) -> Result<(), RuntimeError> {
        self.serve_until(app, std::future::pending()).await
    }

    /// Serve as [`Listeners::serve`] until `shutdown` resolves, then shut
    /// down gracefully: the worker stops claiming and finishes the sends in
    /// flight, the sweep finishes the batch it is erasing, and both
    /// listeners stop accepting and finish the requests they are answering.
    /// It returns once all of them have stopped.
    pub async fn serve_until(
        self,
        app: Assembled,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Result<(), RuntimeError> {
        let work = app.background_work();
        let named = |running: bool| {
            let names = work.iter().filter(|(_, runs)| *runs == running);
            names.map(|(name, _)| *name).collect::<Vec<_>>().join(", ")
        };
        tracing::info!(workers = %named(true), "Registry Messaging background work");
        let waiting = named(false);
        if !waiting.is_empty() {
            tracing::warn!(
                waiting = %waiting,
                "Registry Messaging started without sending after a restore; this work does not run until an ordinary start"
            );
        }
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let worker_stopped = stopped.clone();
        // A worker that ends early is a failure, so a held one waits for the
        // stop instead.
        let worker = async move {
            match app.worker {
                Some(worker) => worker.run(worker_stopped).await,
                None => stop_requested(worker_stopped).await,
            }
        };
        let sweep_stopped = stopped.clone();
        let retention = async move {
            match app.retention {
                Some(sweep) => sweep.run(SWEEP_INTERVAL, sweep_stopped).await,
                None => stop_requested(sweep_stopped).await,
            }
        };
        let public = axum::serve(self.public, app.public)
            .with_graceful_shutdown(stop_requested(stopped.clone()));
        let metrics = self.metrics.map(|listener| {
            axum::serve(listener, app.metrics).with_graceful_shutdown(stop_requested(stopped))
        });
        let listeners = async move {
            let public = async {
                public.await.map_err(|source| RuntimeError::Listen {
                    listener: "listener",
                    source,
                })
            };
            let metrics = async {
                match metrics {
                    Some(metrics) => metrics.await.map_err(|source| RuntimeError::Listen {
                        listener: "metricsListener",
                        source,
                    }),
                    None => Ok(()),
                }
            };
            tokio::try_join!(public, metrics).map(|_| ())
        };
        tokio::pin!(listeners, worker, retention, shutdown);
        tokio::select! {
            served = &mut listeners => return served,
            () = &mut worker => return Err(RuntimeError::Stopped { task: "dispatch worker" }),
            () = &mut retention => return Err(RuntimeError::Stopped { task: "retention sweep" }),
            () = &mut shutdown => {}
        }
        tracing::info!("Registry Messaging is shutting down and finishing the work in flight");
        stop.send_replace(true);
        let (served, (), ()) = tokio::join!(listeners, worker, retention);
        tracing::info!("Registry Messaging stopped");
        served
    }
}

/// Resolve once `stopped` turns true. The sender outlives every listener,
/// so the channel closing is not a stop request.
async fn stop_requested(mut stopped: tokio::sync::watch::Receiver<bool>) {
    if stopped.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// The start record: the runtime version, the active package digest, the
/// retention periods this deployment enforces, and whether sending is held.
/// It names no principal, contact, or secret.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeStarted {
    event: &'static str,
    runtime_version: &'static str,
    package_digest: String,
    retention: serde_json::Value,
    sending_held: bool,
}

impl RuntimeStarted {
    fn new(retention: RetentionConfig, package_digest: String, sending_held: bool) -> Self {
        Self {
            event: RUNTIME_STARTED_EVENT,
            runtime_version: registry_platform_buildinfo::DISPLAY_VERSION,
            package_digest,
            retention: retention.report(),
            sending_held,
        }
    }
}

/// Resolve the audit reference keying secret, naming the reference on
/// refusal and never the key bytes.
fn resolve_audit_secret(
    secrets: &SecretResolver,
    reference: &str,
) -> Result<ProtectedSecret, RuntimeError> {
    secrets.resolve(reference).map_err(|error| {
        RuntimeError::AuditSecret(describe_secret_failure(
            "audit.hashKeyRef",
            reference,
            &error,
        ))
    })
}

async fn open_audit(
    config: &RuntimeConfig,
    secrets: &SecretResolver,
    process: Option<&str>,
) -> Result<MessagingAudit, RuntimeError> {
    let audit_secret = resolve_audit_secret(secrets, config.audit.key.hash_key_ref.as_str())?;
    let profile = AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        audit_secret.expose_secret().to_vec(),
    ))
    .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?;
    let mut destination = config.audit.destination()?;
    if let Some(process) = process {
        destination = destination
            .for_process(process)
            .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?;
    }
    let writer = AuditWriter::open(destination, config.posture_report().posture())
        .await
        .map_err(|error| RuntimeError::AuditJournal(error.to_string()))?;
    Ok(MessagingAudit::new(writer, profile.key_hasher()))
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("{}: {}\n  next: {}", .0.code(), .0, .0.suggested_action())]
    DatabaseTransport(registry_platform_config::DatabaseTransportError),
    #[error(transparent)]
    Activation(#[from] ActivationError),
    #[error("the messaging command arguments are invalid")]
    Arguments,
    #[error("MESSAGING_LOG must be one of error, warn, or info")]
    Logging,
    #[error(transparent)]
    Config(#[from] RuntimeConfigError),
    /// The runtime document was refused, with every rule it breaks.
    #[error("the Messaging runtime configuration was refused\n{}", .0.render_human().trim_end())]
    ConfigurationRefused(Report),
    #[error("the Messaging audit destination could not be opened or extended: {0}")]
    AuditJournal(String),
    /// The action was committed, and its outcome record could not be
    /// written: the change stands, and the audit destination needs
    /// attention.
    #[error(
        "the Messaging {action} was applied, and its audit outcome could not be recorded: {detail}"
    )]
    AuditUnconfirmed {
        action: &'static str,
        detail: String,
    },
    /// The COMMIT of a database step failed, so the step may have been
    /// applied.
    #[error(
        "the Messaging {stage} may have been applied; its commit could not be confirmed: {source}"
    )]
    OutcomeUnknown {
        stage: &'static str,
        #[source]
        source: StoreError,
    },
    #[error("{0}")]
    AuditSecret(String),
    /// A database step of provisioning or startup failed. The step is named
    /// because the remedies differ: an unreachable server, a database nobody
    /// migrated, and a refused credential are different operator tasks.
    #[error("the Messaging {stage} failed: {source}")]
    Database {
        stage: &'static str,
        #[source]
        source: StoreError,
    },
    #[error("the Messaging {listener} could not bind or serve: {source}")]
    Listen {
        listener: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("the Messaging dispatcher could not be configured: {0}")]
    Dispatch(String),
    #[error("the Messaging limits could not be configured: {0}")]
    Limits(String),
    #[error(transparent)]
    Retention(RetentionError),
    #[error("the Messaging {0}")]
    Provider(#[from] ProviderActivationError),
    #[error("the Messaging {task} stopped")]
    Stopped { task: &'static str },
    #[error("the Messaging shutdown signal handler could not be installed: {0}")]
    Signal(#[source] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operational_log_level_is_a_closed_vocabulary() {
        assert_eq!(operational_log_level(None).unwrap(), LevelFilter::INFO);
        assert_eq!(
            operational_log_level(Some("info")).unwrap(),
            LevelFilter::INFO
        );
        assert_eq!(
            operational_log_level(Some("warn")).unwrap(),
            LevelFilter::WARN
        );
        assert_eq!(
            operational_log_level(Some("error")).unwrap(),
            LevelFilter::ERROR
        );
        for refused in ["debug", "trace", "registry_messaging=trace", "", "INFO"] {
            assert!(
                matches!(
                    operational_log_level(Some(refused)),
                    Err(RuntimeError::Logging)
                ),
                "{refused} was accepted"
            );
        }
    }

    #[test]
    fn a_refused_runtime_document_is_reported_with_every_finding_at_its_position() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("runtime.yaml");
        std::fs::write(
            &path,
            format!(
                "apiVersion: {}\nkind: {}\nlistenr: {{}}\ndatabse: {{}}\n",
                registry_messaging_core::MESSAGING_RUNTIME_API_VERSION,
                registry_messaging_core::MESSAGING_RUNTIME_KIND,
            ),
        )
        .unwrap();
        let Err(RuntimeError::ConfigurationRefused(report)) =
            load_config(&path, crate::config::DEFAULT_POSTURE)
        else {
            panic!("the document was not refused with a report");
        };
        let unknown: Vec<_> = report
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "config.unknown-key")
            .map(|diagnostic| {
                let source = diagnostic.source.as_ref().unwrap();
                (diagnostic.path.as_str(), source.line, source.column)
            })
            .collect();
        assert_eq!(
            unknown,
            [
                ("/listenr", Some(3), Some(1)),
                ("/databse", Some(4), Some(1))
            ]
        );
        let rendered = RuntimeError::ConfigurationRefused(report).to_string();
        assert!(rendered.contains("runtime.yaml:3:1"), "{rendered}");
        assert!(rendered.contains("runtime.yaml:4:1"), "{rendered}");
    }

    #[test]
    fn the_command_requires_a_runtime_config_and_a_subcommand() {
        assert!(command()
            .try_get_matches_from(["messaging", "serve"])
            .is_err());
        assert!(command()
            .try_get_matches_from(["messaging", "--runtime-config", "/etc/messaging.yaml"])
            .is_err());
        let matches = command()
            .try_get_matches_from([
                "messaging",
                "--runtime-config",
                "/etc/messaging.yaml",
                "serve",
            ])
            .unwrap();
        assert_eq!(matches.subcommand_name(), Some("serve"));
        assert!(command()
            .try_get_matches_from([
                "messaging",
                "--runtime-config",
                "/etc/messaging.yaml",
                "migrate"
            ])
            .is_err());
        assert!(command()
            .try_get_matches_from([
                "messaging",
                "--runtime-config",
                "/etc/messaging.yaml",
                "send"
            ])
            .is_err());
    }

    #[test]
    fn the_start_record_names_only_the_version_the_package_the_retention_and_the_hold() {
        let record = serde_json::to_value(RuntimeStarted::new(
            RetentionConfig::default(),
            format!("sha256:{}", "a".repeat(64)),
            false,
        ))
        .unwrap();
        let object = record.as_object().unwrap();
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "event",
                "packageDigest",
                "retention",
                "runtimeVersion",
                "sendingHeld"
            ]
        );
        assert_eq!(object["event"], RUNTIME_STARTED_EVENT);
    }

    #[tokio::test]
    async fn the_writer_records_the_start_as_a_minimized_entry() {
        let directory = tempfile::tempdir().unwrap();
        let audit = directory.path().join("audit").join("messaging.jsonl");
        let profile =
            AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(vec![7u8; 32]))
                .unwrap();
        let writer = AuditWriter::open(
            registry_platform_audit::AuditDestination::File(
                registry_platform_audit::FileDestination::new(&audit).unwrap(),
            ),
            registry_platform_config::Posture::Production,
        )
        .await
        .unwrap();
        let journal = MessagingAudit::new(writer, profile.key_hasher());
        journal
            .append_background(
                serde_json::to_value(RuntimeStarted::new(
                    RetentionConfig::default(),
                    format!("sha256:{}", "a".repeat(64)),
                    false,
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        drop(journal);
        let written = std::fs::read_to_string(&audit).unwrap();
        assert_eq!(written.lines().count(), 1);
        assert!(written.contains(RUNTIME_STARTED_EVENT));
    }
}
