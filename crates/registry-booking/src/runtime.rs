// SPDX-License-Identifier: Apache-2.0

//! Service assembly and the supervised background loops: `booking serve`
//! builds the store connection, the authenticator, the audit writer, and the
//! booking service, then runs the HTTP listener beside four workers: hold
//! expiry, reminder-intent dispatch, hook delivery, and retention sweeps.
//! A worker that dies stops the process rather than letting the runtime keep
//! selling capacity its clocks no longer guard.
//! On SIGTERM or SIGINT, `serve` stops accepting, finishes the requests it is
//! answering, and ends.
//!
//! Reminder dispatch and declared appointment observers are the places the
//! runtime speaks to another system. Reminder dispatch renders due intents;
//! observer delivery sends canonical envelopes captured with the appointment
//! transaction and can never mutate Booking from a receiver's response.
//!
//! For reminders,
//! each due outbox intent is rendered as one shared hook envelope in canonical
//! JSON and POSTed with `content-type: application/json` to the
//! operator-configured URL for its purpose through the platform dispatch core.
//! Delivery attempts may repeat after a destination accepts an event whose
//! outcome the runtime cannot record; receivers deduplicate by the event's
//! stable identifier, and a signed delivery also carries a stable idempotency
//! key. The transport and notification bus remain external (INT-02). When no
//! destination is configured the outbox is the boundary: intents are recorded
//! and set aside as local, never pretended delivered.
//!
//! A cancellation or reschedule cancels the appointment's reminders no
//! attempt has started on inside its own transaction. A reminder a
//! dispatcher already holds is checked under its lease immediately before
//! the send and set aside when its appointment was cancelled or moved. A
//! cancel or reschedule that commits between that check and the send still
//! sends the stale reminder, and the receiver gets no ordering promise
//! across processes: that is inherent to at-least-once delivery.

use registry_platform_config::DeclaredPosture;
use std::collections::BTreeMap;
use std::future::Future;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use clap::{Arg, Command};
use futures::{future::BoxFuture, FutureExt as _};
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_config::{ProtectedSecret, SecretReference, SecretResolver};
use registry_platform_crypto::delivery_signature::{
    distinct_delivery_keys, sign, DeliveryKey, DeliveryKeys,
};
use registry_platform_dispatch::postgres::{DispatchOutcome, DispatchWorker, WorkerConfig};
use registry_platform_hooks::delivery::ActivatedUrlHookDestinations;
use registry_platform_hooks::{Causation, EnvelopeLimits, EventSubject, HookEnvelope};
use registry_platform_httputil::destination::{
    DestinationRequestError, EventDestinationPolicy, EventDestinationRequest,
    EventDestinationRequestTemplate, SignedEventHeaders,
};
use registry_platform_oidc::task_grant::TaskGrantStatusRegistry;
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Interval, MissedTickBehavior};

use crate::audit::BookingAudit;
use crate::auth::BookingAuthenticator;
use crate::config::{
    LoadedBookingPolicy, ReminderDestinationConfig, ReminderRoutes, RuntimeConfig,
    RuntimeConfigError, TaskGrantStatus, REMINDER_MAXIMUM_BODY_BYTES,
};
use crate::hooks::{
    invalid_delivery_key, repeated_delivery_key, repeated_rotation_key, ActivatedHooks,
    HookActivationError, HookRuntimeIdentity, CURRENT_KEY_MEMBER, PREVIOUS_KEY_MEMBER,
};
use crate::http::{metrics_router, router, HttpState};
use crate::metrics::{count_requests, Metrics, Worker};
use crate::service::BookingService;
use crate::store::{OutboxRow, PostgresStore, RoleMode, StoreError, SINGLE_ROLE_STATEMENT};

mod intents;

/// How long the requests in flight may take once a stop has begun.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
/// How often each background loop wakes. The intervals are fixed constants,
/// not configuration: they are internal mechanics of one deployment, not an
/// operator-tunable contract.
const WORKER_INTERVAL: Duration = Duration::from_secs(2);
/// Retention sweeps run every thirtieth maintenance tick.
const RETENTION_TICKS: u8 = 30;
/// How many holds one expiry pass may retire.
const HOLD_EXPIRY_BATCH: i64 = 100;
/// The most intents one test dispatch pass carries before it stops.
const INTENT_DRAIN_LIMIT: usize = 1024;
/// One rendered reminder event is bounded, as is the whole request.
const REMINDER_CONFIG_PATH: &str = "destinations.reminders";

#[must_use]
pub fn command() -> Command {
    Command::new("booking")
        .version(registry_platform_buildinfo::DISPLAY_VERSION)
        .about("Run and maintain Registry Booking")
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
        .subcommand(Command::new("serve").about("Run the Booking HTTP service"))
}

pub async fn run(
    matches: &clap::ArgMatches,
    declared: DeclaredPosture,
) -> Result<(), RuntimeError> {
    let path = matches
        .get_one::<String>("runtime-config")
        .ok_or(RuntimeError::Arguments)?;
    match matches.subcommand_name() {
        Some("serve") => {
            // Installed before anything is prepared, so a failure to install a
            // handler refuses startup.
            let shutdown =
                registry_platform_httpsec::shutdown_signal().map_err(RuntimeError::Signal)?;
            serve_from_path_until(path, declared, shutdown).await
        }
        _ => Err(RuntimeError::Arguments),
    }
}

/// Name the provisioning or startup act a store failure happened in.
fn database_step(stage: &'static str) -> impl Fn(StoreError) -> RuntimeError {
    move |source| match source {
        StoreError::DatabaseTransport(error) => RuntimeError::DatabaseTransport(error),
        StoreError::PostureMismatch { message, action } => {
            RuntimeError::PostureMismatch { message, action }
        }
        source => RuntimeError::Database { stage, source },
    }
}

pub async fn serve_from_path(
    path: impl AsRef<Path>,
    declared: DeclaredPosture,
) -> Result<(), RuntimeError> {
    serve_from_path_until(path, declared, std::future::pending()).await
}

/// Serve as [`serve_from_path`] until `shutdown` resolves, then drain as
/// [`StartupInputs::serve_until`] does.
pub async fn serve_from_path_until(
    path: impl AsRef<Path>,
    declared: DeclaredPosture,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RuntimeError> {
    StartupInputs::load(path, declared)?
        .serve_until(shutdown)
        .await
}

/// The runtime configuration and policy one start serves. [`Self::load`] checks
/// every read of the package against its digest, and [`Self::serve_until`] reads
/// neither again, so what a caller inspected here is what it runs.
pub struct StartupInputs {
    declared: DeclaredPosture,
    config: RuntimeConfig,
    policy: LoadedBookingPolicy,
    held: bool,
}

impl StartupInputs {
    pub fn load(path: impl AsRef<Path>, declared: DeclaredPosture) -> Result<Self, RuntimeError> {
        let path = path.as_ref();
        let config =
            RuntimeConfig::load(path, declared).map_err(
                |error| match crate::config::startup_report(path, &error, declared) {
                    Some(report) => RuntimeError::ConfigurationRefused(report),
                    None => RuntimeError::Config(error),
                },
            )?;
        // The posture is reported once, also when the package is then refused.
        let policy = config
            .load_policy()
            .inspect_err(|_| config.posture_report().log_startup())?;
        Ok(Self {
            declared,
            config,
            policy,
            held: false,
        })
    }

    #[must_use]
    pub fn config(&self) -> &RuntimeConfig {
        &self.config
    }

    #[must_use]
    pub fn package_digest(&self) -> &str {
        &self.policy.package_digest
    }

    /// Serve without sending reminders and hooks and without erasing expired
    /// data, for a start after a restore: all of it waits until a start
    /// without this. The API and hold expiry run, and deadlines keep running:
    /// a hook past its payload retention is never delivered.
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

    /// Serve until `shutdown` resolves, then stop accepting and finish the
    /// requests in flight. A request that takes longer than [`SHUTDOWN_GRACE`]
    /// is not answered, and the stop is then an error.
    pub async fn serve_until(
        self,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), RuntimeError> {
        serve_inputs(self, shutdown).await
    }
}

async fn serve_inputs(
    inputs: StartupInputs,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), RuntimeError> {
    let StartupInputs {
        declared,
        config,
        policy: loaded,
        held,
    } = inputs;
    config.posture_report().log_startup();
    let package_digest = loaded.package_digest;
    tracing::info!(package_digest = %package_digest, "verified Booking package");
    let policy = loaded.policy;
    let project_id = policy.project.id.to_string();
    let policy_digest = policy.policy_digest();
    let secrets = secret_resolver(&config)?;
    let call_context = config.call_context_verifier(&secrets)?;
    let store = PostgresStore::connect_runtime_pooled(
        &config.database.as_database_config(),
        config.database.pool.as_ref(),
        &secrets,
        config.development_witness(),
    )
    .map_err(database_step("runtime database configuration"))?
    .with_busy_source_profiles(&config.authentication.oidc.busy_import_profiles);
    store
        .ready()
        .await
        .map_err(database_step("schema readiness check"))?;

    // The activation ledger names the package `bookingctl apply` accepted
    // for this database. Startup serves only that package, on the database
    // the ledger recorded, and writes no activation state of its own.
    let active = store
        .check_active_package(&crate::store::ActivePackage {
            posture: declared.posture,
            database_id: config.database_id(),
            package_digest: &package_digest,
        })
        .await
        .map_err(database_step("activation check"))?;
    match store
        .effective_role_mode()
        .await
        .and_then(|mode| mode.ok_or(StoreError::Corrupt))
        .map_err(database_step("role mode check"))?
    {
        // A ledger that recorded split mode for a credential that can now
        // write it means a grant or a membership was added after the apply.
        // An object the runtime role owns or a schema CREATE privilege
        // survives a reapply, so it is named with the statement that removes
        // it rather than as drift the next apply's grants correct.
        RoleMode::Single if active.role_mode == RoleMode::Split => {
            let refusal = store
                .split_weakness()
                .await
                .map_err(database_step("role mode check"))?
                .unwrap_or(StoreError::RoleModeDrift);
            return Err(database_step("role mode check")(refusal));
        }
        RoleMode::Single => tracing::warn!(role_mode = "single", "{SINGLE_ROLE_STATEMENT}"),
        RoleMode::Split => {
            if let Some(refusal) = store
                .split_weakness()
                .await
                .map_err(database_step("role mode check"))?
            {
                return Err(database_step("role mode check")(refusal));
            }
            if let Some(refusal) = store
                .missing_runtime_grants()
                .await
                .map_err(database_step("role mode check"))?
            {
                return Err(database_step("role mode check")(refusal));
            }
            tracing::info!(
                role_mode = "split",
                "the runtime credential cannot write the Booking activation ledger"
            )
        }
    }

    // The accepted package's policy is the one apply published, under the
    // stored revision and the project id apply adopted.
    let (stored_id, policy_revision, stored_digest) = store
        .booking_meta()
        .await
        .map_err(database_step("deployment identity read"))?;
    if stored_id != project_id {
        return Err(RuntimeError::DeploymentIdentity);
    }
    if stored_digest != policy_digest {
        return Err(database_step("activation check")(StoreError::Corrupt));
    }
    let database_schema = store
        .schema_name()
        .await
        .map_err(database_step("hook schema discovery"))?;
    let hook_payload_retention =
        Duration::from_secs(u64::from(config.retention.hook_payload_retention_days) * 24 * 60 * 60);

    let peer_policy = registry_platform_httputil::PeerPolicy::from_posture(declared.posture);
    // Resolve and validate every destination, including its signing material,
    // before the listener binds.
    let hooks = ActivatedHooks::activate(
        &policy.hook_declarations(),
        &config.destinations.hooks,
        &secrets,
        HookRuntimeIdentity {
            posture: declared.posture,
            database_id: config.database_id().to_owned(),
            package_digest: package_digest.clone(),
            project_id: project_id.clone(),
            policy_revision,
            policy_digest: policy_digest.clone(),
        },
        database_schema,
        hook_payload_retention,
    )?;

    let reminders = activate_reminder_delivery_with_peer_policy(
        config.destinations.reminders.as_ref(),
        hooks.destination_bindings(),
        &secrets,
        peer_policy,
    )
    .map_err(RuntimeError::Destination)?;

    // The audit destination is keyed and opened before the listener binds,
    // so a mis-provisioned deployment never serves a request it cannot hold
    // to account.
    let (audit_hasher, audit) = open_audit(&config, &secrets, None).await?;

    // Name every retained event whose captured recipient this deployment
    // does not have. The worker holds those back and sends the others, so
    // they do not refuse startup.
    let hook_delivery = hooks.delivery_service(store.clone(), audit.clone());
    for blocked in hook_delivery
        .blocked_destinations()
        .await
        .map_err(|_| RuntimeError::HookDelivery)?
    {
        blocked.warn();
    }

    let sources = config.issuer_sources(&secrets).await?;
    let authenticator = Arc::new(
        BookingAuthenticator::new(&config.authentication.oidc, sources)
            .map_err(|error| RuntimeConfigError::InvalidIssuerSet {
                message: error.to_string(),
            })?
            .with_peer_policy(peer_policy)
            .with_call_context_verifier(call_context),
    );

    // A deployment that lists status authorities resolves every commitment
    // through that exact registry. An unlisted source therefore fails closed
    // instead of falling back to the short-lived offline path, which only
    // `unchecked-final-fifteen-minutes` selects. Loading refuses a file that
    // states neither, so an absent member is never read as the offline path.
    let task_grant_status = match &config.task_grant_status {
        Some(TaskGrantStatus::UncheckedFinalFifteenMinutes) => None,
        Some(TaskGrantStatus::Authorities(authorities)) => Some(Arc::new(
            TaskGrantStatusRegistry::activate(
                &crate::config::task_grant_status_endpoints(authorities),
                config.task_grant_resource(),
                &secrets,
                peer_policy,
            )
            .map_err(|_| RuntimeError::TaskGrantStatus)?,
        )),
        None => return Err(RuntimeError::TaskGrantStatus),
    };

    let service = Arc::new(
        BookingService::new(
            store.clone(),
            policy,
            project_id.clone(),
            policy_revision,
            policy_digest,
            audit_hasher,
            audit,
            config.retention.receipt_retention_days,
            &authenticator,
        )
        .with_hooks(hooks)
        .with_task_grant_status(task_grant_status),
    );

    let metrics = Arc::new(
        Metrics::default()
            .with_refusals(Arc::clone(authenticator.refusals()))
            .with_sending_held(held),
    );

    let intent_dispatcher = intents::intent_dispatcher(store.clone())
        .await
        .map_err(database_step("delivery intent dispatcher"))?;
    let app = router(HttpState {
        posture: config.posture_report().clone(),
        service,
        authenticator,
    })
    .layer(axum::middleware::from_fn_with_state(
        Arc::clone(&metrics),
        count_requests,
    ));
    let listener = tokio::net::TcpListener::bind(config.listener.bind.socket_addr()).await?;
    // Both sockets bind before either serves, so a metrics address already in
    // use refuses startup rather than leaving a runtime nobody can scrape.
    let metrics_listener = match &config.metrics_listener {
        Some(metrics_listener) => Some((
            tokio::net::TcpListener::bind(metrics_listener.bind.socket_addr()).await?,
            metrics_router(
                Arc::clone(&metrics),
                store.clone(),
                config.posture_report().posture(),
            ),
        )),
        None => None,
    };
    tracing::info!(
        metrics_listener = metrics_listener.is_some(),
        "Booking listeners bound"
    );

    // Every step that can refuse startup is above, so a refused start runs no
    // worker. The set aborts its workers when it drops, so a host that drops
    // this future leaves none running either.
    let mut work: Vec<(&'static str, BoxFuture<'static, ()>)> = Vec::new();
    let expiry_store = store.clone();
    let expiry_metrics = Arc::clone(&metrics);
    work.push((
        "hold expiry",
        Box::pin(async move {
            let mut interval = worker_timer();
            loop {
                interval.tick().await;
                let now = expiry_store.observed_now();
                match expiry_store.expire_due_holds(now, HOLD_EXPIRY_BATCH).await {
                    Ok(expired) => {
                        expiry_metrics.record_worker_success(Worker::HoldExpiry);
                        if expired > 0 {
                            tracing::info!(expired, "Booking hold expiry pass retired due holds");
                        }
                    }
                    Err(error) => tracing::warn!(
                        error = %error,
                        "Booking hold expiry pass did not complete"
                    ),
                }
            }
        }),
    ));

    // One lane, so each intent is leased and sent in turn, as the outbox
    // was always drained.
    let intent_worker = DispatchWorker::new(
        intent_dispatcher.clone(),
        Arc::new(intents::IntentTransport::new(
            intent_dispatcher,
            project_id.clone(),
            reminders.map(Arc::new),
        )),
        WorkerConfig {
            concurrency: NonZeroUsize::MIN,
            idle_poll: WORKER_INTERVAL,
        },
    );
    let (intent_shutdown, intent_shutdown_rx) = tokio::sync::watch::channel(false);
    work.push((
        "reminder dispatch",
        Box::pin(async move {
            // Keep the sender for the lifetime of the supervised worker. Runtime
            // shutdown aborts this future and releases the dispatch loop.
            let _keepalive = intent_shutdown;
            intent_worker.run(intent_shutdown_rx).await;
        }),
    ));

    let (hook_shutdown, hook_shutdown_rx) = tokio::sync::watch::channel(false);
    work.push((
        "hook delivery",
        Box::pin(async move {
            // Keep the sender for the lifetime of the supervised worker. Runtime
            // shutdown aborts this future and releases the shared delivery loop.
            let _keepalive = hook_shutdown;
            hook_delivery.worker().run(hook_shutdown_rx).await;
        }),
    ));

    // Receipt, cursor and owner retention have separate clocks. Claim rows,
    // history and the audit journal remain intact; terminal dispatch metadata
    // uses the receipt period and preserves active/replayable work.
    let claim_owner_retention_days = config.retention.claim_owner_retention_days;
    let receipt_retention_days = config.retention.receipt_retention_days;
    let retention_store = store.clone();
    let retention_metrics = Arc::clone(&metrics);
    work.push(("retention", Box::pin(async move {
        let mut interval = worker_timer();
        let mut ticks = 0_u8;
        loop {
            interval.tick().await;
            ticks = (ticks + 1) % RETENTION_TICKS;
            if ticks != 0 {
                continue;
            }
            let now = retention_store.observed_now();
            let mut completed = true;
            if let Err(error) = retention_store.erase_expired_cursors(now).await {
                completed = false;
                tracing::warn!(error = %error, "Booking cursor retention pass did not complete");
            }
            if let Err(error) = retention_store
                .erase_expired_claim_owners(now, claim_owner_retention_days)
                .await
            {
                completed = false;
                tracing::warn!(error = %error, "Booking claim owner retention pass did not complete");
            }
            if let Err(error) = retention_store.erase_terminal_dispatch(now, receipt_retention_days).await {
                completed = false;
                tracing::warn!(error = %error, "Booking terminal dispatch retention pass did not complete");
            }
            if let Err(error) = retention_store.erase_expired_attempts(now).await {
                completed = false;
                tracing::warn!(
                    error = %error,
                    "Booking attempt receipt retention pass did not complete"
                );
            }
            if completed {
                retention_metrics.record_worker_success(Worker::Retention);
            }
        }
    })));

    // A list of what a held start runs, so other work waits by default.
    if held {
        let (running, waiting): (Vec<_>, Vec<_>) = work
            .into_iter()
            .partition(|(name, _)| *name == "hold expiry");
        work = running;
        let waiting: Vec<_> = waiting.iter().map(|(name, _)| *name).collect();
        tracing::warn!(
            waiting = %waiting.join(", "),
            "Booking started without sending after a restore; this work does not run until an ordinary start"
        );
    }
    let names: Vec<_> = work.iter().map(|(name, _)| *name).collect();
    tracing::info!(workers = %names.join(", "), "Booking background work");
    let (worker_stopped, worker_stops) = mpsc::channel(WORKER_STOP_CAPACITY);
    let mut workers = JoinSet::new();
    for (name, worker) in work {
        workers.spawn(supervise(name, worker_stopped.clone(), worker));
    }
    drop(worker_stopped);

    serve_until_worker_stops(
        listener,
        app,
        metrics_listener,
        workers,
        worker_stops,
        shutdown,
        SHUTDOWN_GRACE,
    )
    .await
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("{}: {}\n  next: {}", .0.code(), .0, .0.suggested_action())]
    DatabaseTransport(registry_platform_config::DatabaseTransportError),
    #[error("{}: {message}\n  next: {action}", crate::store::POSTURE_MISMATCH)]
    PostureMismatch {
        message: &'static str,
        action: &'static str,
    },
    #[error("the booking command arguments are invalid")]
    Arguments,
    #[error(transparent)]
    Config(#[from] RuntimeConfigError),
    /// The runtime file or its packaged policy refused at startup, with
    /// every finding at its position in the file.
    #[error("the Booking runtime configuration was refused")]
    ConfigurationRefused(registry_platform_yaml::Report),
    #[error("the Booking secret configuration is invalid")]
    SecretConfiguration,
    #[error("the Booking audit key could not be derived")]
    Audit,
    #[error("{0}")]
    AuditSecret(String),
    #[error("the Booking audit destination is unavailable: {0}")]
    AuditDestination(String),
    /// A database step of provisioning or startup failed. The step is named
    /// because a bare store error says the database refused and not which
    /// act it refused, and the acts have different remedies: an unreachable
    /// server, a database nobody migrated, an identity nobody adopted, and a
    /// policy that cannot be published are four different operator tasks.
    #[error("the Booking {stage} failed: {source}")]
    Database {
        stage: &'static str,
        #[source]
        source: StoreError,
    },
    #[error("the Booking listener could not bind or serve")]
    Listen(#[from] std::io::Error),
    #[error("the Booking reminder destination is invalid: {0}")]
    Destination(String),
    #[error("the Booking task-grant status configuration is invalid")]
    TaskGrantStatus,
    #[error(transparent)]
    HookActivation(#[from] HookActivationError),
    #[error("the Booking retained hook deliveries could not be read, or one of them names a handler Booking does not run")]
    HookDelivery,
    #[error("a Booking background worker stopped")]
    WorkerStopped,
    #[error("the stop signal handler could not be installed: {0}")]
    Signal(#[source] std::io::Error),
    #[error("Booking stopped before it had answered every request in flight")]
    ShutdownTimeout,
    #[error("the deployment's project id does not match the authored policy")]
    DeploymentIdentity,
    #[error("a due reminder intent could not be rendered as an event")]
    ReminderEvent,
}

impl RuntimeError {
    /// The reader's report when startup refused the runtime file or the
    /// packaged policy, so `booking` prints its CFG-DIAG-2 lines
    /// unchanged after its own one-sentence refusal.
    #[must_use]
    pub fn configuration_report(&self) -> Option<&registry_platform_yaml::Report> {
        match self {
            Self::ConfigurationRefused(report)
            | Self::Config(RuntimeConfigError::Policy(report)) => Some(report),
            _ => None,
        }
    }
}

/// Serve until `shutdown` resolves or a supervised background loop stops. The
/// listener never stops on its own, so a clean return without a requested stop
/// means a worker stopped, and the process reports that as a failure for
/// whatever supervises it to restart. Either way the requests in flight get
/// `grace` to finish, and the other workers have stopped when this returns.
async fn serve_until_worker_stops(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    metrics: Option<(tokio::net::TcpListener, axum::Router)>,
    mut workers: JoinSet<()>,
    stops: mpsc::Receiver<&'static str>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    grace: Duration,
) -> Result<(), RuntimeError> {
    let (stopped, mut metrics_stop) = tokio::sync::watch::channel(());
    let metrics = metrics.map(|(listener, app)| {
        tokio::spawn(async move {
            // A listener that fails while the runtime serves is reported when
            // it fails, not at shutdown. The API listener keeps serving.
            if let Err(error) = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = metrics_stop.changed().await;
                })
                .await
            {
                tracing::error!(error = %error, "the Booking metrics listener failed");
            }
        })
    });
    let (stopping, stop_began) = tokio::sync::oneshot::channel();
    let serving = async move {
        let served = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let requested = tokio::select! {
                    biased;
                    () = worker_stop(stops) => false,
                    () = shutdown => true,
                };
                let _ = stopping.send(requested);
            })
            .await;
        drop(stopped);
        if let Some(metrics) = metrics {
            if let Err(error) = metrics.await {
                tracing::error!(error = %error, "the Booking metrics listener stopped unexpectedly");
            }
        }
        served
    };
    tokio::pin!(serving);
    let ended = tokio::select! {
        biased;
        requested = stop_began => {
            let drained = tokio::time::timeout(grace, &mut serving).await;
            match (requested, drained) {
                (_, Ok(Err(error))) => Err(error.into()),
                (Ok(true), Ok(Ok(()))) => Ok(()),
                (Ok(true), Err(_)) => Err(RuntimeError::ShutdownTimeout),
                _ => Err(RuntimeError::WorkerStopped),
            }
        }
        served = &mut serving => served
            .map_err(RuntimeError::from)
            .and(Err(RuntimeError::WorkerStopped)),
    };
    // Wait for the aborted workers. An audit append, or a dispatch claim or
    // finish, that one had begun runs in a task of its own and can still hold
    // the audit file or the database pool when this returns. It ends with the
    // runtime of the caller.
    workers.shutdown().await;
    ended
}

/// One slot per supervised loop, so a stopping worker never blocks on the
/// listener reading its report.
const WORKER_STOP_CAPACITY: usize = 16;

/// Run a background loop and report its end. The loops never return on their
/// own, so a supervised loop that finishes usually carries a panic, and its
/// name travels to the listener. The loop runs inside this future, so aborting
/// the task that runs it stops the loop.
async fn supervise(
    name: &'static str,
    stopped: mpsc::Sender<&'static str>,
    worker: impl Future<Output = ()> + Send + 'static,
) {
    // A panicked worker is discarded, never resumed.
    match std::panic::AssertUnwindSafe(worker).catch_unwind().await {
        Ok(()) => tracing::error!(worker = name, "a Booking background worker returned"),
        Err(panic) => {
            let error = panic
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("no panic message");
            tracing::error!(worker = name, error, "a Booking background worker panicked");
        }
    }
    if stopped.send(name).await.is_err() {
        tracing::debug!(worker = name, "the Booking listener had already stopped");
    }
}

/// Resolve once a supervised background loop has stopped. A process whose
/// clocks no longer fire keeps neither its listener nor its readiness.
async fn worker_stop(mut stopped: mpsc::Receiver<&'static str>) {
    match stopped.recv().await {
        Some(worker) => tracing::error!(
            worker,
            "stopping the Booking listener after a background worker stopped"
        ),
        None => {
            tracing::error!("stopping the Booking listener after every background worker stopped")
        }
    }
}

fn worker_timer() -> Interval {
    let mut interval = tokio::time::interval(WORKER_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    interval
}

/// Derive the identifier-hash key and open the audit destination: the
/// runtime's own, or the sibling `process` names beside it for a companion
/// command, which never shares the runtime's single-writer file.
pub async fn open_audit(
    config: &RuntimeConfig,
    secrets: &SecretResolver,
    process: Option<&str>,
) -> Result<(registry_platform_audit::AuditKeyHasher, BookingAudit), RuntimeError> {
    let audit_secret = resolve_audit_secret(secrets, config.audit.key.hash_key_ref.as_str())?;
    let audit_profile =
        AuditProfile::production_from_secret_bytes(audit_secret.expose_secret().to_vec().into())
            .map_err(|_| RuntimeError::Audit)?;
    let mut destination = config
        .audit
        .destination()
        .map_err(|error| RuntimeError::AuditDestination(error.to_string()))?;
    if let Some(process) = process {
        destination = destination
            .for_process(process)
            .map_err(|error| RuntimeError::AuditDestination(error.to_string()))?;
    }
    let writer = AuditWriter::open(destination, config.posture_report().posture())
        .await
        .map_err(|error| RuntimeError::AuditDestination(error.operator_description()))?;
    Ok((audit_profile.key_hasher(), BookingAudit::new(writer)))
}

/// Resolve the audit key, naming the reference on refusal.
/// The audit destination is keyed before the listener binds, so this refusal is the
/// first line an operator sees on a mis-provisioned deployment. It carries a
/// valid configured reference and the rule that broke, never the key bytes.
fn resolve_audit_secret(
    secrets: &SecretResolver,
    reference: &str,
) -> Result<ProtectedSecret, RuntimeError> {
    secrets.resolve(reference).map_err(|error| {
        RuntimeError::AuditSecret(crate::config::describe_secret_failure(
            "audit.hashKeyRef",
            reference,
            &error,
        ))
    })
}

pub fn secret_resolver(config: &RuntimeConfig) -> Result<SecretResolver, RuntimeError> {
    config
        .secret_providers
        .resolver(config.development_witness())
        .map_err(|_| RuntimeError::SecretConfiguration)
}

// ---------------------------------------------------------------------------
// Reminder dispatch
// ---------------------------------------------------------------------------

/// The frozen outbound transport for due reminder intents: one fixed origin
/// and a signed request template and key set per configured destination.
///
/// Public, with its fields kept private, so the database suite can point a
/// dispatch pass at a local destination it controls. What the deployment
/// sends, and how it reads each answer back, is only observable against a
/// destination that answers.
pub struct ReminderTransport {
    policy: EventDestinationPolicy,
    fallback: ReminderRequestTarget,
    purposes: BTreeMap<&'static str, ReminderRequestTarget>,
}

struct ReminderRequestTarget {
    template: EventDestinationRequestTemplate,
    keys: DeliveryKeys,
}

impl ReminderRequestTarget {
    fn render(
        &self,
        event: RenderedReminderEvent,
        attempt_started_at: SystemTime,
    ) -> Result<EventDestinationRequest, DestinationRequestError> {
        let timestamp = attempt_started_at
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| DestinationRequestError::InvalidHeaderValue)?
            .as_secs();
        let signature = sign(&self.keys, &event.id, timestamp, &event.body)
            .map_err(|_| DestinationRequestError::InvalidHeaderValue)?;
        self.template.render_signed_event(
            SignedEventHeaders {
                id: event.id.as_bytes(),
                timestamp: timestamp.to_string().as_bytes(),
                signature: signature.as_bytes(),
            },
            event.body,
        )
    }
}

impl ReminderTransport {
    fn target_for_purpose(&self, purpose: &str) -> Option<&ReminderRequestTarget> {
        match purpose {
            "confirmation" | "change" | "cancellation" | "reminder" => {
                Some(self.purposes.get(purpose).unwrap_or(&self.fallback))
            }
            _ => None,
        }
    }
}

fn resolve_delivery_key(
    secrets: &SecretResolver,
    path: &str,
    reference: &SecretReference,
) -> Result<DeliveryKey, String> {
    let secret = secrets
        .resolve_binary_reference(reference)
        .map_err(|error| {
            format!(
                "{path} could not be resolved: {error}. {}",
                error.suggested_action()
            )
        })?;
    let bytes = secret.expose_secret();
    DeliveryKey::new(bytes)
        .map_err(|error| invalid_delivery_key(path, bytes.len(), bytes.ends_with(b"\n"), error))
}

fn key_members(keys: &DeliveryKeys) -> impl Iterator<Item = (&'static str, &DeliveryKey)> {
    std::iter::once((CURRENT_KEY_MEMBER, keys.current()))
        .chain(keys.previous().map(|key| (PREVIOUS_KEY_MEMBER, key)))
}

fn check_delivery_keys(
    reminders: &ReminderTransport,
    hooks: &ActivatedUrlHookDestinations,
) -> Result<(), String> {
    let keys = key_members(&reminders.fallback.keys)
        .map(|(member, key)| (format!("{REMINDER_CONFIG_PATH}.{member}"), key))
        .chain(reminders.purposes.iter().flat_map(|(purpose, target)| {
            key_members(&target.keys).map(move |(member, key)| {
                (
                    format!("{REMINDER_CONFIG_PATH}.purposes.{purpose}.{member}"),
                    key,
                )
            })
        }))
        .chain(hooks.bindings.iter().flat_map(|(id, destination)| {
            key_members(destination.keys())
                .map(move |(member, key)| (format!("destinations.hooks.{id}.{member}"), key))
        }))
        .collect::<Vec<_>>();
    distinct_delivery_keys(keys.iter().map(|(path, key)| (path.as_str(), *key)))
        .map_err(|error| repeated_delivery_key(error.first(), error.second()))
}

/// Activate the reminder transport and refuse any key reused among reminders
/// and the already activated observer destinations.
///
/// # Errors
/// Returns the configuration paths and operator action without key values.
pub fn activate_reminder_delivery(
    destination: Option<&ReminderDestinationConfig>,
    hooks: &ActivatedUrlHookDestinations,
    secrets: &SecretResolver,
) -> Result<Option<ReminderTransport>, String> {
    activate_reminder_delivery_with_peer_policy(
        destination,
        hooks,
        secrets,
        registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
    )
}

fn activate_reminder_delivery_with_peer_policy(
    destination: Option<&ReminderDestinationConfig>,
    hooks: &ActivatedUrlHookDestinations,
    secrets: &SecretResolver,
    peer_policy: registry_platform_httputil::PeerPolicy,
) -> Result<Option<ReminderTransport>, String> {
    let Some(destination) = destination else {
        return Ok(None);
    };
    let transport = reminder_transport(destination, secrets, peer_policy)?;
    check_delivery_keys(&transport, hooks)?;
    Ok(Some(transport))
}

/// Compile the fallback and every configured purpose destination into the
/// frozen transport the dispatch loop sends through.
///
/// # Errors
/// Returns the operator-facing refusal for a destination that cannot activate.
pub fn reminder_transport(
    destination: &ReminderDestinationConfig,
    secrets: &SecretResolver,
    peer_policy: registry_platform_httputil::PeerPolicy,
) -> Result<ReminderTransport, String> {
    let ReminderRoutes {
        policy,
        fallback,
        mut purposes,
    } = destination
        .prepare_routes(|_| false)
        .map_err(|errors| {
            errors
                .iter()
                .map(|error| format!("{}: {error}. {}", error.pointer(), error.suggested_action()))
                .collect::<Vec<_>>()
                .join("\n")
        })?
        .ok_or_else(|| {
            "destinations.reminders.allowedPrivateCidrs must contain valid private ranges"
                .to_owned()
        })?;
    let load_target = |config_path: &str,
                       template: EventDestinationRequestTemplate,
                       reference: &SecretReference,
                       previous: Option<&SecretReference>|
     -> Result<_, String> {
        let current_path = format!("{config_path}.{CURRENT_KEY_MEMBER}");
        let previous_path = format!("{config_path}.{PREVIOUS_KEY_MEMBER}");
        let current = resolve_delivery_key(secrets, &current_path, reference)?;
        let previous = previous
            .map(|reference| resolve_delivery_key(secrets, &previous_path, reference))
            .transpose()?;
        let keys = DeliveryKeys::new(current, previous)
            .map_err(|_| repeated_rotation_key(&previous_path, &current_path))?;
        Ok(ReminderRequestTarget { template, keys })
    };
    let fallback = load_target(
        REMINDER_CONFIG_PATH,
        fallback,
        &destination.hmac_sha256_key_ref,
        destination.previous_hmac_sha256_key_ref.as_ref(),
    )?;
    let purpose_targets = destination
        .purposes
        .iter()
        .map(|(purpose, entry)| {
            let template = purposes.remove(purpose).ok_or_else(|| {
                format!("{REMINDER_CONFIG_PATH}.purposes.{purpose} has no compiled target")
            })?;
            load_target(
                &format!("{REMINDER_CONFIG_PATH}.purposes.{purpose}"),
                template,
                &entry.hmac_sha256_key_ref,
                entry.previous_hmac_sha256_key_ref.as_ref(),
            )
            .map(|target| (purpose, target))
        })
        .collect::<Result<_, _>>()?;
    Ok(ReminderTransport {
        policy: policy.with_peer_policy(peer_policy),
        fallback,
        purposes: purpose_targets,
    })
}

/// Render one due intent as the shared hook envelope in canonical JSON, the
/// same envelope an observer delivery carries: the intent's own id, the
/// deployment it came from, the purpose it was minted under, the instant it
/// fell due, the appointment and revision it concerns, and the payload the
/// runtime committed.
struct RenderedReminderEvent {
    id: String,
    body: Vec<u8>,
}

fn reminder_event(
    project_id: &str,
    row: &OutboxRow,
) -> Result<RenderedReminderEvent, RuntimeError> {
    let id = row.outbox_id.to_string();
    let product = row.event_product.as_str();
    if !matches!(product, "scheduling" | "booking") {
        return Err(RuntimeError::ReminderEvent);
    }
    let envelope = HookEnvelope {
        id: id.clone(),
        event_type: format!("org.registrystack.{product}.{}", row.purpose),
        source: format!("urn:registrystack:{product}:{project_id}"),
        time: SystemTime::from(row.due_at).into(),
        subject: EventSubject::record(
            format!("/v1/appointments/{}", row.claim_id),
            row.appointment_revision,
        ),
        dataschema: format!("urn:registrystack:{product}:reminder-data:{}", row.purpose),
        data: row.payload.clone(),
        causation: Causation::root(&id),
    };
    let body = envelope
        .to_canonical_bytes(&EnvelopeLimits::tightened_to(REMINDER_MAXIMUM_BODY_BYTES))
        .map_err(|_| RuntimeError::ReminderEvent)?;
    Ok(RenderedReminderEvent {
        id: envelope.id,
        body,
    })
}

/// How one dispatch attempt's outcome is held, before it is written back.
enum Delivery {
    /// The destination took the event.
    Delivered,
    /// The attempt proved nothing either way: try again after a backoff.
    Transient,
    /// The destination refused the event outright: hold it for the operator
    /// instead of retrying a refusal forever.
    Refused,
}

fn delivery_of(status: u16) -> Delivery {
    match status {
        200..=299 => Delivery::Delivered,
        408 | 429 | 500..=599 => Delivery::Transient,
        _ => Delivery::Refused,
    }
}

/// Carry every due intent through one dispatch attempt, one at a time,
/// until none is due. A transport failure proves nothing and schedules a
/// retry on the frozen schedule; a refusal outside the retry classes, a
/// payload that cannot become an event, and an exhausted attempt budget set
/// the intent aside as failed for the operator; with no destination
/// configured the intent is set aside as local: recorded, never pretended
/// delivered. A claimed reminder whose appointment was cancelled or moved to
/// a newer revision is set aside without a send.
///
/// The runtime runs the same dispatch as a supervised worker; this pass is
/// the bounded form the database suite drives.
/// When a destination accepts a send but its outcome is unrecorded, lease
/// recovery counts an uncertain attempt and schedules a retry. Receivers
/// deduplicate repeated events by their stable envelope identifier.
///
/// # Errors
///
/// Returns the store failure that stopped the pass. A destination's answer,
/// whatever it is, is an outcome written back and not an error.
pub async fn dispatch_due_intents(
    store: &PostgresStore,
    project_id: &str,
    transport: Option<Arc<ReminderTransport>>,
) -> Result<(), StoreError> {
    let dispatcher = intents::intent_dispatcher(store.clone()).await?;
    let transport =
        intents::IntentTransport::new(dispatcher.clone(), project_id.to_owned(), transport);
    for _ in 0..INTENT_DRAIN_LIMIT {
        match dispatcher.dispatch_once(&transport).await {
            Ok(DispatchOutcome::Idle) => return Ok(()),
            Ok(_) => {}
            Err(_) => return Err(StoreError::IntentDispatch),
        }
    }
    Ok(())
}

/// One leased delivery intent, held by a test between its claim and its
/// finish.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub struct IntentLeaseForTest(registry_platform_dispatch::postgres::LeasedJob<OutboxRow>);

#[cfg(feature = "postgres-test")]
impl IntentLeaseForTest {
    #[must_use]
    pub fn outbox_id(&self) -> uuid::Uuid {
        self.0.job.outbox_id
    }

    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.0.job.purpose
    }

    #[must_use]
    pub fn claim_id(&self) -> uuid::Uuid {
        self.0.job.claim_id
    }

    #[must_use]
    pub fn payload(&self) -> &serde_json::Value {
        &self.0.job.payload
    }

    #[must_use]
    pub fn attempt(&self) -> i16 {
        self.0.attempt
    }
}

/// Lease the next due intent as the dispatch worker would, without sending
/// it.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn claim_due_intent_for_test(
    store: &PostgresStore,
) -> Result<Option<IntentLeaseForTest>, StoreError> {
    let dispatcher = intents::intent_dispatcher(store.clone()).await?;
    let claim = dispatcher
        .claim()
        .await
        .map_err(|_| StoreError::IntentDispatch)?;
    Ok(claim.leased().map(IntentLeaseForTest))
}

/// Record the outcome of a leased intent under its lease: delivered, or a
/// transient failure.
///
/// # Errors
///
/// Returns [`StoreError::IntentDispatch`] when the lease no longer owns the
/// intent.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn finish_intent_for_test(
    store: &PostgresStore,
    lease: &IntentLeaseForTest,
    delivered: bool,
) -> Result<(), StoreError> {
    let dispatcher = intents::intent_dispatcher(store.clone()).await?;
    let outcome = if delivered {
        registry_platform_dispatch::SendOutcome::Accepted {
            receiver_reference: None,
        }
    } else {
        registry_platform_dispatch::SendOutcome::Transient { retry_after: None }
    };
    dispatcher
        .finish(
            &lease.0,
            registry_platform_dispatch::Sent {
                outcome,
                detail: (),
            },
        )
        .await
        .map_err(|_| StoreError::IntentDispatch)?;
    Ok(())
}

/// Send one leased intent as the dispatch worker would, under its lease,
/// and record the outcome the send returned.
///
/// # Errors
///
/// Returns [`StoreError::IntentDispatch`] when the send started nothing
/// because the lease no longer owns the intent, or when the outcome could
/// not be recorded under it.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub async fn send_claimed_intent_for_test(
    store: &PostgresStore,
    project_id: &str,
    transport: Option<Arc<ReminderTransport>>,
    lease: &IntentLeaseForTest,
) -> Result<(), StoreError> {
    use registry_platform_dispatch::postgres::DispatchTransport as _;

    let dispatcher = intents::intent_dispatcher(store.clone()).await?;
    let transport =
        intents::IntentTransport::new(dispatcher.clone(), project_id.to_owned(), transport);
    let sent = transport
        .send(&lease.0)
        .await
        .map_err(|_| StoreError::IntentDispatch)?;
    dispatcher
        .finish(&lease.0, sent)
        .await
        .map_err(|_| StoreError::IntentDispatch)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone as _, Utc};
    use registry_platform_config::SecretProvider;
    use serde_json::Value;
    use uuid::Uuid;

    fn intent(purpose: &str) -> OutboxRow {
        let due = Utc.with_ymd_and_hms(2026, 10, 5, 8, 0, 0).unwrap();
        OutboxRow {
            event_product: "booking".to_owned(),
            outbox_id: Uuid::new_v4(),
            purpose: purpose.to_owned(),
            claim_id: Uuid::new_v4(),
            appointment_revision: 3,
            due_at: due,
            payload: serde_json::json!({"appointment": "a-1", "minutesBefore": 60}),
        }
    }

    /// A requested stop finishes the request being answered and is a clean
    /// return, unlike the stop a background worker forces.
    #[tokio::test]
    async fn a_requested_stop_finishes_the_request_in_flight() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // Reserved, so nothing else answers on it once the service stops.
        let port = registry_platform_testing::ReservedPort::new();
        let address = port.address();
        let listener = tokio::net::TcpListener::bind(address).await.unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let app = axum::Router::new().route(
            "/",
            axum::routing::get({
                let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
                move || async move {
                    entered.notify_one();
                    release.notified().await;
                    "finished"
                }
            }),
        );
        let (_worker, stops) = mpsc::channel(1);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn(serve_until_worker_stops(
            listener,
            app,
            None,
            JoinSet::new(),
            stops,
            async {
                let _ = stopped.await;
            },
            SHUTDOWN_GRACE,
        ));
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: booking\r\n\r\n")
            .await
            .unwrap();
        entered.notified().await;
        stop.send(()).unwrap();
        // The listener closes first, while the admitted request still waits.
        tokio::time::timeout(Duration::from_secs(10), async {
            while tokio::net::TcpStream::connect(address).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a stopping service accepts no new connection");
        assert!(!serving.is_finished());
        release.notify_one();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.ends_with("finished"), "{answer}");
        serving.await.unwrap().expect("a requested stop is clean");
    }

    /// A request that never finishes cannot hold a stop past its limit, and the
    /// caller learns that the stop was not clean.
    #[tokio::test]
    async fn a_stop_ends_at_its_limit_while_a_request_is_unanswered() {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let app = axum::Router::new().route(
            "/",
            axum::routing::get({
                let entered = Arc::clone(&entered);
                move || async move {
                    entered.notify_one();
                    std::future::pending::<()>().await;
                }
            }),
        );
        let (_worker, stops) = mpsc::channel(1);
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: booking\r\n\r\n")
            .await
            .unwrap();
        let stopped = tokio::time::timeout(
            Duration::from_secs(10),
            serve_until_worker_stops(
                listener,
                app,
                None,
                JoinSet::new(),
                stops,
                async move { entered.notified().await },
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("the stop ends at its limit");
        assert!(
            matches!(stopped, Err(RuntimeError::ShutdownTimeout)),
            "{stopped:?}"
        );
    }

    /// When one worker ends, the server stops the others and returns only after
    /// they are gone, so nothing they hold outlives it.
    #[tokio::test]
    async fn a_worker_that_panics_or_returns_stops_the_listener_as_a_failure() {
        for panics in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (stopped, stops) = mpsc::channel(WORKER_STOP_CAPACITY);
            let mut workers = JoinSet::new();
            workers.spawn(supervise("hold expiry", stopped.clone(), async move {
                assert!(!panics, "the supervised worker panics");
            }));
            let held = Arc::new(());
            let audit = Arc::clone(&held);
            workers.spawn(supervise("retention", stopped.clone(), async move {
                let _audit = audit;
                std::future::pending::<()>().await;
            }));
            let result = serve_until_worker_stops(
                listener,
                axum::Router::new(),
                None,
                workers,
                stops,
                std::future::pending(),
                SHUTDOWN_GRACE,
            )
            .await;
            assert!(matches!(result, Err(RuntimeError::WorkerStopped)));
            assert_eq!(
                Arc::strong_count(&held),
                1,
                "the other worker still runs after the server returned"
            );
        }
    }

    #[test]
    fn a_due_intent_renders_as_the_shared_hook_envelope() {
        let row = intent("reminder");
        let rendered = reminder_event("registry-north", &row).unwrap();
        let event: Value = serde_json::from_slice(&rendered.body).unwrap();
        assert_eq!(event["id"], row.outbox_id.to_string());
        assert_eq!(event["source"], "urn:registrystack:booking:registry-north");
        assert_eq!(event["type"], "org.registrystack.booking.reminder");
        assert_eq!(event["time"], "2026-10-05T08:00:00Z");
        assert_eq!(
            event["subject"],
            serde_json::json!({
                "recordReference": format!("/v1/appointments/{}", row.claim_id),
                "recordRevision": 3,
            })
        );
        assert_eq!(
            event["dataschema"],
            "urn:registrystack:booking:reminder-data:reminder"
        );
        assert_eq!(event["data"]["minutesBefore"], 60);
        assert_eq!(event["causation"]["root"], row.outbox_id.to_string());
        assert!(event.get("specversion").is_none());
        // The receiver parses the bytes with the same decoder an observer
        // delivery goes through.
        let decoded = registry_platform_hooks::HookEnvelope::from_canonical_bytes(
            &rendered.body,
            &registry_platform_hooks::EnvelopeLimits::tightened_to(REMINDER_MAXIMUM_BODY_BYTES),
        )
        .unwrap();
        assert_eq!(decoded.id, row.outbox_id.to_string());
    }

    #[test]
    fn a_retained_intent_retries_under_the_original_product_identity() {
        let mut row = intent("confirmation");
        row.event_product = "scheduling".to_owned();
        let original = reminder_event("booking-office", &row).unwrap();
        let event: Value = serde_json::from_slice(&original.body).unwrap();
        assert_eq!(
            event["source"],
            "urn:registrystack:scheduling:booking-office"
        );
        assert_eq!(event["type"], "org.registrystack.scheduling.confirmation");
        assert_eq!(
            event["dataschema"],
            "urn:registrystack:scheduling:reminder-data:confirmation"
        );
        assert_eq!(event["id"], row.outbox_id.to_string());
        assert_eq!(event["data"], row.payload);
        assert_eq!(
            reminder_event("booking-office", &row).unwrap().body,
            original.body
        );
        row.event_product = "unknown".to_owned();
        assert!(reminder_event("booking-office", &row).is_err());
    }

    fn reminder_secrets(keys: &[(&str, &[u8])]) -> (tempfile::TempDir, SecretResolver) {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        for (name, bytes) in keys {
            let path = directory.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let resolver = SecretResolver::new([SecretProvider::File], directory.path()).unwrap();
        (directory, resolver)
    }

    fn reminder_destination(origin: &str) -> ReminderDestinationConfig {
        serde_json::from_value(serde_json::json!({
            "url": format!("{origin}/fallback"),
            "hmacSha256KeyRef": "secret:file/current"
        }))
        .unwrap()
    }

    #[test]
    fn invalid_reminder_keys_name_the_path_size_newline_and_action_once() {
        let mut overlong = [0x5a; 65];
        overlong[64] = b'\n';
        let mut encoded = [0x5a; 32];
        encoded[..6].copy_from_slice(b"whsec_");
        let cases: &[(&[u8], &str)] = &[
            (&[0x5a; 31], "31 bytes (trailing newline: false). Supply 32 to 64 exact key bytes."),
            (&overlong, "65 bytes (trailing newline: true). Supply 32 to 64 exact key bytes."),
            (&encoded, "32 bytes (trailing newline: false). Supply the exact key bytes without the whsec_ encoding."),
        ];
        for (key, detail) in cases {
            let (_directory, secrets) = reminder_secrets(&[("current", key)]);
            let error = reminder_transport(
                &reminder_destination("http://127.0.0.1:1"),
                &secrets,
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
            )
            .err()
            .expect("invalid signing material is refused");
            assert_eq!(
                error,
                format!("destinations.reminders.hmacSha256KeyRef has {detail}")
            );
        }
    }

    #[test]
    fn unavailable_and_empty_reminder_keys_include_the_secret_reason_and_action() {
        use registry_platform_config::SecretError;

        for (keys, reason) in [
            (&[][..], SecretError::Unavailable),
            (&[("current", &[][..])][..], SecretError::InvalidValue),
        ] {
            let (_directory, secrets) = reminder_secrets(keys);
            let error = reminder_transport(
                &reminder_destination("http://127.0.0.1:1"),
                &secrets,
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
            )
            .err()
            .expect("unavailable or empty signing material is refused");
            assert_eq!(
                error,
                format!(
                    "destinations.reminders.hmacSha256KeyRef could not be resolved: {reason}. {}",
                    reason.suggested_action()
                )
            );
        }
    }

    #[test]
    fn a_reminder_key_equal_to_an_activated_observer_key_is_refused_after_its_file_is_removed() {
        use registry_platform_hooks::delivery::activate_url_hook_destinations;

        for (observer_current, observer_previous, duplicate_member) in [
            (TEST_CURRENT, None, "hmacSha256KeyRef"),
            (
                TEST_PREVIOUS,
                Some("secret:file/observer-previous"),
                "previousHmacSha256KeyRef",
            ),
        ] {
            let (directory, secrets) = reminder_secrets(&[
                ("current", &TEST_CURRENT),
                ("observer", &observer_current),
                ("observer-previous", &TEST_CURRENT),
            ]);
            let transport = reminder_transport(
                &reminder_destination("http://127.0.0.1:1"),
                &secrets,
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
            )
            .unwrap();
            let mut hook = serde_json::json!({
                "url": "https://events.example.test/hook",
                "hmacSha256KeyRef": "secret:file/observer"
            });
            if let Some(previous) = observer_previous {
                hook["previousHmacSha256KeyRef"] = serde_json::json!(previous);
            }
            let hooks =
                serde_json::from_value(serde_json::json!({"appointment-events": hook})).unwrap();
            let activated = activate_url_hook_destinations(
                "test",
                &hooks,
                &secrets,
                1024,
                registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
            )
            .unwrap();
            std::fs::remove_file(directory.path().join("observer")).unwrap();
            std::fs::remove_file(directory.path().join("observer-previous")).unwrap();
            let error = check_delivery_keys(&transport, &activated).unwrap_err();
            let first = "destinations.reminders.hmacSha256KeyRef";
            let second = format!("destinations.hooks.appointment-events.{duplicate_member}");
            assert_eq!(error, format!(
                "{first} and {second} resolve to the same key bytes. Give {second} its own key by writing 32 new random bytes to another secret and referencing it there."
            ));
        }
    }

    #[test]
    fn a_reminder_previous_key_equal_to_its_current_key_names_both_paths_and_rotation() {
        let (_directory, secrets) = reminder_secrets(&[("current", &TEST_CURRENT)]);
        let mut destination = reminder_destination("http://127.0.0.1:1");
        destination.previous_hmac_sha256_key_ref = Some(destination.hmac_sha256_key_ref.clone());
        let error = reminder_transport(
            &destination,
            &secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
        .err()
        .unwrap();
        let previous = "destinations.reminders.previousHmacSha256KeyRef";
        let current = "destinations.reminders.hmacSha256KeyRef";
        assert_eq!(error, format!(
            "{previous} holds the same bytes as {current}. To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}."
        ));
    }

    const TEST_CURRENT: [u8; 32] = [0x5a; 32];
    const TEST_PURPOSE: [u8; 32] = [0x5b; 32];
    const TEST_PREVIOUS: [u8; 32] = [0x5c; 32];

    async fn capture_reminders(
        purposes: &[&str],
        times: &[SystemTime],
    ) -> (OutboxRow, Vec<wiremock::Request>) {
        use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(202))
            .mount(&server)
            .await;
        let (_directory, secrets) = reminder_secrets(&[
            ("current", &TEST_CURRENT),
            ("purpose", &TEST_PURPOSE),
            ("previous", &TEST_PREVIOUS),
        ]);
        let mut destination = reminder_destination(&server.uri());
        destination.previous_hmac_sha256_key_ref =
            Some(SecretReference::parse("secret:file/previous").unwrap());
        destination.purposes.confirmation = Some(
            serde_json::from_value(serde_json::json!({
                "url": format!("{}/confirmed", server.uri()),
                "hmacSha256KeyRef": "secret:file/purpose"
            }))
            .unwrap(),
        );
        let transport = reminder_transport(
            &destination,
            &secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
        .unwrap();
        assert!(transport.target_for_purpose("unknown").is_none());
        let row = intent("confirmation");
        for (&purpose, &time) in purposes.iter().zip(times) {
            let request = transport
                .target_for_purpose(purpose)
                .unwrap()
                .render(reminder_event("registry-north", &row).unwrap(), time)
                .unwrap();
            transport
                .policy
                .send(request, Duration::from_secs(5))
                .await
                .unwrap();
        }
        (row, server.received_requests().await.unwrap())
    }

    fn captured_header<'a>(request: &'a wiremock::Request, name: &str) -> &'a str {
        request.headers[name].to_str().unwrap()
    }

    fn signed_content(
        request: &wiremock::Request,
    ) -> registry_platform_crypto::delivery_signature::SignedContent<'_> {
        registry_platform_crypto::delivery_signature::SignedContent {
            id: captured_header(request, "webhook-id"),
            timestamp: captured_header(request, "webhook-timestamp"),
            signature: captured_header(request, "webhook-signature"),
            body: &request.body,
        }
    }

    #[tokio::test]
    async fn reminders_use_the_fallback_or_the_selected_purpose_url() {
        let (_, requests) = capture_reminders(
            &["confirmation", "change", "cancellation", "reminder"],
            &[SystemTime::UNIX_EPOCH; 4],
        )
        .await;
        assert_eq!(
            requests
                .iter()
                .map(|request| request.url.path())
                .collect::<Vec<_>>(),
            ["/confirmed", "/fallback", "/fallback", "/fallback"]
        );
    }

    #[tokio::test]
    async fn a_reminder_purpose_signs_with_its_own_key() {
        use registry_platform_crypto::delivery_signature::verify_authenticity;

        let (_, requests) = capture_reminders(&["confirmation"], &[SystemTime::UNIX_EPOCH]).await;
        let keys = |key: &[u8]| DeliveryKeys::new(DeliveryKey::new(key).unwrap(), None).unwrap();
        verify_authenticity(&keys(&TEST_PURPOSE), signed_content(&requests[0])).unwrap();
        assert!(verify_authenticity(&keys(&TEST_CURRENT), signed_content(&requests[0])).is_err());
    }

    #[tokio::test]
    async fn reminders_use_the_outbox_id_as_webhook_id() {
        let (row, requests) = capture_reminders(
            &["confirmation"; 2],
            &[
                SystemTime::UNIX_EPOCH,
                SystemTime::UNIX_EPOCH + Duration::from_secs(30),
            ],
        )
        .await;
        for request in &requests {
            let envelope: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(
                captured_header(request, "webhook-id"),
                row.outbox_id.to_string()
            );
            assert_eq!(envelope["id"], row.outbox_id.to_string());
        }
        assert_ne!(
            captured_header(&requests[0], "webhook-signature"),
            captured_header(&requests[1], "webhook-signature")
        );
    }

    #[tokio::test]
    async fn reminder_rendering_converts_the_given_instant_to_unix_seconds() {
        let lease = SystemTime::UNIX_EPOCH + Duration::from_millis(1_788_048_001_123);
        let (_, requests) = capture_reminders(&["reminder"], &[lease]).await;
        assert_eq!(
            captured_header(&requests[0], "webhook-timestamp"),
            "1788048001"
        );
    }

    #[tokio::test]
    async fn a_previous_reminder_key_adds_a_second_entry_after_the_current_one() {
        let (_, requests) = capture_reminders(&["reminder"], &[SystemTime::UNIX_EPOCH]).await;
        let content = signed_content(&requests[0]);
        let signature = |key: &[u8]| {
            let keys = DeliveryKeys::new(DeliveryKey::new(key).unwrap(), None).unwrap();
            sign(&keys, content.id, 0, content.body).unwrap()
        };
        assert_eq!(
            content.signature,
            format!("{} {}", signature(&TEST_CURRENT), signature(&TEST_PREVIOUS))
        );
    }

    #[test]
    fn the_delivery_verdict_partitions_the_status_line() {
        assert!(matches!(delivery_of(200), Delivery::Delivered));
        assert!(matches!(delivery_of(204), Delivery::Delivered));
        assert!(matches!(delivery_of(408), Delivery::Transient));
        assert!(matches!(delivery_of(429), Delivery::Transient));
        assert!(matches!(delivery_of(503), Delivery::Transient));
        assert!(matches!(delivery_of(301), Delivery::Refused));
        assert!(matches!(delivery_of(401), Delivery::Refused));
        assert!(matches!(delivery_of(422), Delivery::Refused));
    }

    #[test]
    fn the_offering_pool_anchors_are_collected_without_duplicates() {
        use registry_booking_core::{
            ArrivalOffering, BookingMode, BookingPolicy, ExactTimeOffering, HoldPolicy,
            OfferingPolicy, ServicePolicy,
        };
        use registry_platform_yaml::{LocalId, ProjectIdentity};
        let exact_time = || {
            Some(ExactTimeOffering {
                party_counts: Default::default(),
                duration_minutes: 30,
                duration_selection: None,
                opening_coverage: registry_booking_core::OpeningCoverage::ServiceInterval,
                allow_resource_selection: false,
                buffer_before_minutes: 5,
                buffer_after_minutes: 5,
                lead_time_minutes: 60,
                horizon_days: 30,
                pool: "north".to_owned(),
                start_increment_minutes: 30,
                maximum_recipients: 1,
            })
        };
        let offering =
            |id: &str, exact: Option<ExactTimeOffering>, arrival: Option<ArrivalOffering>| {
                OfferingPolicy {
                    id: id.to_owned(),
                    service: "s1".to_owned(),
                    label: id.to_owned(),
                    mode: if exact.is_some() {
                        BookingMode::ExactTime
                    } else {
                        BookingMode::ArrivalWindow
                    },
                    location: "l1".to_owned(),
                    because: "test".to_owned(),
                    exact_time: exact,
                    arrival,
                    cancellation_cutoff_minutes: 240,
                    reminders: Vec::new(),
                    duplicate_active_key: None,
                    requires_capabilities: Vec::new(),
                    prerequisites: Vec::new(),
                }
            };
        let policy = BookingPolicy {
            api_version: "test".to_owned(),
            kind: "test".to_owned(),
            project: ProjectIdentity::new(LocalId::new("standalone").unwrap(), "1".to_owned()),
            services: vec![ServicePolicy {
                id: "s1".to_owned(),
                label: "Service".to_owned(),
            }],
            offerings: vec![
                offering("o1", exact_time(), None),
                // The same pool again: one anchor, not two.
                offering("o2", exact_time(), None),
                offering(
                    "o3",
                    None,
                    Some(ArrivalOffering {
                        window: Some("w-morning".to_owned()),
                        lead_time_minutes: 60,
                        horizon_days: 30,
                    }),
                ),
            ],
            holiday_sets: Vec::new(),
            openings: Vec::new(),
            channels: Vec::new(),
            hold_policy: HoldPolicy {
                ttl_minutes: 10,
                maximum_per_caller: 2,
                because: "test".to_owned(),
            },
            hooks: Vec::new(),
        };
        assert_eq!(
            crate::store::policy_pool_ids(&policy),
            vec!["north".to_owned()]
        );
    }

    #[test]
    fn reminder_prepares_every_written_path_before_resolving_keys() {
        let (_directory, secrets) = reminder_secrets(&[]);
        let mut destination = reminder_destination("https://receivers.example.test");
        destination.purposes.confirmation = Some(
            serde_json::from_value(serde_json::json!({
                "url": "https://receivers.example.test/one/../confirmation",
                "hmacSha256KeyRef": "secret:file/missing-purpose"
            }))
            .unwrap(),
        );
        let error = reminder_transport(
            &destination,
            &secrets,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
        .err()
        .expect("the written path is refused");
        assert!(
            error.contains("/destinations/reminders/purposes/confirmation/url"),
            "{error}"
        );
    }

    #[test]
    fn production_reminder_transport_accepts_only_loopback_plaintext() {
        let (_directory, secrets) = reminder_secrets(&[("current", &TEST_CURRENT[..])]);
        for (origin, accepted) in [
            ("http://127.0.0.1:8080", true),
            ("http://10.0.0.5:8080", false),
            ("https://receiver.example.test", true),
            ("https://localhost", false),
        ] {
            let destination = reminder_destination(origin);
            assert_eq!(
                reminder_transport(
                    &destination,
                    &secrets,
                    registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer
                )
                .is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn serve_is_the_only_command_and_any_other_name_is_a_usage_error() {
        let subcommands: Vec<_> = command()
            .get_subcommands()
            .map(|subcommand| subcommand.get_name().to_owned())
            .collect();
        assert_eq!(subcommands, vec!["serve".to_owned()]);

        let error = command()
            .try_get_matches_from([
                "booking",
                "--runtime-config",
                "/nonexistent/runtime.yaml",
                "migrate",
            ])
            .expect_err("serve is the only command");
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
        assert_eq!(error.exit_code(), 2);
    }
}
