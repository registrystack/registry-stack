// SPDX-License-Identifier: Apache-2.0
use crate::{
    adapters::HttpAdapters,
    calendar_trigger, deployment,
    http::{self, HttpState},
    lanes::{LanePlan, Lanes},
    metrics,
    protocol::AdapterSet,
    runtime::RuntimeConfig,
    runtime::MINIMUM_SHUTDOWN_GRACE,
    stop_log::{StopLog, WriteAtEnd},
    store::Store,
    worker::Worker,
    CoordinatorError, Result,
};
use clap::{CommandFactory, Parser};
use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

// Full schema/role inspection is an operator health check. Each worker
// transaction still verifies package activation and key custody before I/O.
const DEPLOYMENT_RECHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Pause between calendar sweeps. An idle check reads one cursor row and an
/// occurrence is due at most once a month, so a second is prompt enough.
const CALENDAR_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// Pause between sweeps of the held runs that a cancel or their limit ends, and
/// of the steps in doubt that are held before the limit.
const HELD_RUN_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
#[derive(Parser)]
#[command(
    name = "coordinator",
    about = "Authenticated Registry Coordinator workflow service",
    version = registry_platform_buildinfo::DISPLAY_VERSION
)]
struct Cli {
    /// Runtime configuration file.
    #[arg(long, value_name = "ABSOLUTE_FILE")]
    runtime_config: PathBuf,
    /// Milliseconds between worker polls.
    #[arg(long,default_value_t=100,value_parser=clap::value_parser!(u64).range(10..=10_000))]
    poll_ms: u64,
    #[arg(
        long,
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    posture: Option<String>,
    /// Serve authenticated recovery operations with worker dispatch disabled.
    #[arg(long)]
    recovery_only: bool,
}
async fn execute(cli: Cli, declared: registry_platform_config::DeclaredPosture) -> Result<()> {
    let shutdown = shutdown_signal()?;
    let inputs = StartupInputs::load(&cli.runtime_config, declared)?;
    serve(
        inputs,
        Duration::from_millis(cli.poll_ms),
        cli.recovery_only,
        shutdown,
    )
    .await
}

/// Run a normal worker and its listeners with shutdown owned by the caller.
pub async fn serve_from_path_until(
    runtime_config: PathBuf,
    declared: registry_platform_config::DeclaredPosture,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    StartupInputs::load(&runtime_config, declared)?
        .serve_until(shutdown)
        .await
}

/// The runtime configuration and packages one start serves. Neither is read again
/// after [`Self::load`], so what a caller inspected here is what
/// [`Self::serve_until`] runs.
pub struct StartupInputs {
    declared: registry_platform_config::DeclaredPosture,
    runtime: RuntimeConfig,
    workflows: deployment::Workflows,
    /// Whether this start sends nothing on its own.
    held: bool,
}

impl StartupInputs {
    pub fn load(
        runtime_config: &Path,
        declared: registry_platform_config::DeclaredPosture,
    ) -> Result<Self> {
        let runtime = RuntimeConfig::load_with_posture(runtime_config, declared)?;
        // The posture is reported once, also when a package is then refused.
        let workflows = verified_workflows(&runtime).inspect_err(|_| log_posture(&runtime))?;
        Ok(Self {
            declared,
            runtime,
            workflows,
            held: false,
        })
    }

    pub fn deployment(&self) -> Result<&deployment::DeploymentConfig> {
        deployment::config(&self.runtime)
    }

    /// How long [`Self::serve_until`] may take after `shutdown` resolved.
    #[must_use]
    pub fn shutdown_grace(&self) -> Duration {
        self.runtime.shutdown_grace()
    }

    #[must_use]
    pub fn workflows(&self) -> &deployment::Workflows {
        &self.workflows
    }

    /// Serve without sending: the start for a restored database, whose newest
    /// part is not known.
    ///
    /// The process then serves its recovery operations only, as with
    /// `--recovery-only`. It admits no case, claims nothing and runs no sweep.
    /// Every other process claims by the same database, so before it listens it
    /// also places the restore hold there, or refuses the start. A hold that
    /// stands stays as it is. An ordinary start does not end the hold. A person
    /// releases it with `coordinatorctl`.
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

    /// Run the worker and its listeners until `shutdown` resolves.
    pub async fn serve_until(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        serve(self, Duration::from_millis(100), false, shutdown).await
    }
}

fn verified_workflows(runtime: &RuntimeConfig) -> Result<deployment::Workflows> {
    let workflows = deployment::load_workflows(deployment::config(runtime)?)?;
    workflows.validate(runtime)?;
    Ok(workflows)
}

fn log_posture(runtime: &RuntimeConfig) {
    if let Some(posture) = &runtime.posture {
        posture.log_startup();
    }
}

async fn serve(
    inputs: StartupInputs,
    poll_interval: Duration,
    recovery_only: bool,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let StartupInputs {
        declared,
        runtime,
        workflows,
        held,
    } = inputs;
    let recovery_only = recovery_only || held;
    let (runtime, workflows) = (Arc::new(runtime), Arc::new(workflows));
    log_posture(&runtime);
    let d = deployment::config(&runtime)?;
    let event_keys = event_ingress_keys(&runtime, recovery_only)?;
    let authenticator = Arc::new(
        d.authenticator(&runtime.secret_providers, runtime.development.as_ref())
            .await?
            .with_peer_policy(crate::adapters::peer_policy(runtime.posture())),
    );
    let store = deployment::open_serving(&runtime, &workflows, recovery_only).await?;
    // The checks below can stop many runs before anything is served.
    let _held_back = WriteAtEnd(store.stops().clone());
    // One worker serves every workflow: start it with each pinned definition
    // compiled, so only earlier snapshots of in-flight runs compile later.
    for (_, package) in workflows.iter() {
        store.definitions().seed(package.definition.clone())?;
    }
    deployment::check_startup(&store, &runtime, workflows.digest()).await?;
    if held {
        let placed = place_restore_hold(&store).await?;
        // The hold comes first in the log, before the runs that it stopped.
        store.warn_of_another_database().await?;
        match placed {
            Some(runs) => StopLog::write_many("restore-review-required", runs),
            // Its reviews can have ended before the backup. Then a person could
            // release it at once, without a look at what went on after that.
            None => tracing::warn!(
                "The restore hold stood before this start, which changed nothing. If the backup already had it, place it again with `coordinatorctl restore-hold`, so that every open case is reviewed."
            ),
        }
    } else if !recovery_only {
        store.check_runtime_bindings(&runtime).await?;
        store.warn_of_another_database().await?;
    }
    if recovery_only {
        store.metrics().set_sending_held();
        deployment::warn_of_unapplied_settings(&store, &runtime, &workflows).await?;
    }
    let adapters: Arc<dyn AdapterSet> =
        Arc::new(HttpAdapters::with_event_keys(&runtime, event_keys)?);
    let lanes = Lanes::new(
        Worker::new(store.clone(), adapters.clone()),
        store.clone(),
        LanePlan::new(&runtime),
    )?;
    let listener = tokio::net::TcpListener::bind(d.listener.bind.socket_addr())
        .await
        .map_err(|_| {
            CoordinatorError::new(
                "listener-unavailable",
                "cannot bind the configured private listener",
            )
        })?;
    let metrics_listener = match &d.metrics_listener {
        Some(metrics) => Some(
            tokio::net::TcpListener::bind(metrics.bind.socket_addr())
                .await
                .map_err(|_| {
                    CoordinatorError::new(
                        "listener-unavailable",
                        "cannot bind the configured metrics listener",
                    )
                    .suggest("free the metricsListener address or choose another private one")
                })?,
        ),
        None => None,
    };
    let state = HttpState {
        recovery_only,
        store: store.clone(),
        runtime: runtime.clone(),
        workflows: workflows.clone(),
        authenticator,
        adapters,
    };
    let (stop, stopped) = watch::channel(false);
    let server = axum::serve(listener, http::router(state))
        .with_graceful_shutdown(stop_requested(stopped.clone()));
    let metrics_server = metrics_listener.map(|listener| {
        axum::serve(
            listener,
            metrics::metrics_router_with_posture(store.clone(), declared.posture),
        )
        .with_graceful_shutdown(stop_requested(stopped.clone()))
    });
    let server = async {
        let public = async {
            server.await.map_err(|_| {
                CoordinatorError::new("listener-unavailable", "the private listener stopped")
            })
        };
        let metrics = async {
            match metrics_server {
                Some(server) => server.await.map_err(|_| {
                    CoordinatorError::new("listener-unavailable", "the metrics listener stopped")
                }),
                None => Ok(()),
            }
        };
        tokio::try_join!(public, metrics).map(|_| ())
    };
    let calendar = sweep_loop(
        CALENDAR_SWEEP_INTERVAL,
        recovery_only,
        stopped.clone(),
        || calendar_trigger::sweep(&store, &workflows, &runtime),
    );
    let held_runs = sweep_loop(
        HELD_RUN_SWEEP_INTERVAL,
        recovery_only,
        stopped.clone(),
        || async {
            let held_runs = store.sweep_held_runs().await;
            store.hold_doubts_near_limit().await || held_runs
        },
    );
    let sweeps = async {
        tokio::join!(calendar, held_runs);
    };
    let polls = worker_loop(
        poll_interval,
        recovery_only,
        stopped.clone(),
        || async {
            // Every mode runs this check, so none needs a timer of its own.
            store.stops().write_held_back(false);
            deployment::check(&store, &runtime, workflows.digest())
                .await
                .map(|_| ())
        },
        || lanes.tick(poll_interval, stop_requested(stopped.clone())),
    );
    let grace = runtime.shutdown_grace();
    let worker = finish_lanes(polls, lanes.drain(), grace);
    tracing::info!(
        listener = %d.listener.bind.socket_addr(),
        metrics_listener = d.metrics_listener.is_some(),
        recovery_only,
        "serving Registry Coordinator"
    );
    serve_until(server, alongside(worker, sweeps), shutdown, stop, grace).await
}

/// Place the restore hold, or say why this start must not go on. Another
/// process on this database, or the next ordinary start, sends without it.
/// When only the last audit entry failed, the hold stands already.
async fn place_restore_hold(store: &Store) -> Result<Option<u64>> {
    store.place_restore_hold_at_start().await.map_err(|error| {
        CoordinatorError {
            message: format!("the restore hold could not be placed or recorded: {}", error.message),
            ..error
        }
        .suggest("check the database and the audit journal, then start again with the hold; do not start it without the hold, because an ordinary start sends what is due")
    })
}

/// Run the worker loop, and let the lanes finish whatever ends it: an attempt
/// that was sent already must record its outcome. After a stop the caller
/// bounds the wait. After an error, or a panic of the loop itself, nobody else
/// does, so the lanes get `grace`.
async fn finish_lanes(
    polls: impl Future<Output = Result<()>>,
    drain: impl Future<Output = ()>,
    grace: Duration,
) -> Result<()> {
    let ended = caught(polls).await.unwrap_or_else(|()| {
        Err(CoordinatorError::new(
            "worker-unavailable",
            "the loop of the durable worker crashed",
        )
        .suggest("start the service again; a step that was interrupted is recovered once its lease expires"))
    });
    match ended {
        Ok(()) => drain.await,
        Err(_) => {
            if tokio::time::timeout(grace, drain).await.is_err() {
                warn_unfinished(grace);
            }
        }
    }
    ended
}

/// The output of `future`, or `Err` when it panicked.
async fn caught<T>(future: impl Future<Output = T>) -> std::result::Result<T, ()> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(move |context| {
        let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            future.as_mut().poll(context)
        }));
        match polled {
            Ok(polled) => polled.map(Ok),
            Err(_) => std::task::Poll::Ready(Err(())),
        }
    })
    .await
}

fn warn_unfinished(grace: Duration) {
    tracing::warn!(
        grace_seconds = grace.as_secs(),
        "stopped with work still in flight; an unfinished attempt is recovered once its lease expires"
    );
}

/// Run the worker loop and the sweeps together, as one part of the service. A
/// worker failure ends it at once, as it ends the service; once the worker has
/// stopped, a sweep in flight finishes first.
async fn alongside(
    worker: impl Future<Output = Result<()>>,
    sweeps: impl Future<Output = ()>,
) -> Result<()> {
    tokio::pin!(worker, sweeps);
    tokio::select! {
        result = &mut worker => {
            result?;
            sweeps.await;
            Ok(())
        }
        () = &mut sweeps => worker.await,
    }
}

/// Sweep every `interval` until a stop is requested, apart from the worker so
/// neither waits on the other. The calendar triggers and the held runs each
/// have a loop of their own. A sweep with a refused
/// check pauses as a failed worker poll does, from one second doubling to the
/// refresh interval, so an outage or a hold is not retried every second. Every
/// fence is checked in the admitting transaction itself; a moved activation is
/// also found by the worker loop's deployment check, which stops the service.
/// A stop ends the loop at its next pause; a sweep in flight finishes first.
async fn sweep_loop<S, SF>(
    interval: Duration,
    recovery_only: bool,
    stopped: watch::Receiver<bool>,
    mut sweep: S,
) where
    S: FnMut() -> SF,
    SF: Future<Output = bool>,
{
    if recovery_only {
        return;
    }
    let mut failures: u32 = 0;
    loop {
        if *stopped.borrow() {
            return;
        }
        let delay = if sweep().await {
            failures = failures.saturating_add(1);
            retry_delay(failures)
        } else {
            failures = 0;
            interval
        };
        if pause(delay, &stopped).await {
            return;
        }
    }
}

/// Recovery disables event intake, so unavailable ingress secrets must not
/// prevent an operator from inspecting and reconciling retained work.
fn event_ingress_keys(
    runtime: &RuntimeConfig,
    recovery_only: bool,
) -> Result<crate::event_trigger::EventKeys> {
    if recovery_only {
        Ok(crate::event_trigger::EventKeys::new())
    } else {
        crate::event_trigger::resolve_keys(runtime)
    }
}

/// Resolve on the first SIGTERM or SIGINT. The handlers are installed before
/// anything is served, so a service that a stop signal could not stop
/// gracefully refuses to start.
fn shutdown_signal() -> Result<impl Future<Output = ()>> {
    registry_platform_httpsec::shutdown_signal().map_err(|_| {
        CoordinatorError::new(
            "signal-unavailable",
            "the SIGTERM handler could not be installed",
        )
        .suggest("start the service again; it does not serve when it could not stop gracefully")
    })
}

/// Resolve once `stopped` turns true. The sender outlives the listener and
/// the worker, so the channel closing is not a stop request.
async fn stop_requested(mut stopped: watch::Receiver<bool>) {
    if stopped.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Sleep for `delay`, ending early when a stop is requested; true when it was.
async fn pause(delay: Duration, stopped: &watch::Receiver<bool>) -> bool {
    tokio::select! {
        biased;
        () = stop_requested(stopped.clone()) => true,
        () = tokio::time::sleep(delay) => false,
    }
}

/// Run the listener and the worker until `shutdown` resolves, then stop both:
/// the listener accepts no new connection and answers the requests it holds,
/// and the worker leases nothing more and finishes the attempts in flight. The
/// worker gets `grace`. The listener gets [`MINIMUM_SHUTDOWN_GRACE`], so that a
/// slow client cannot use up the longer time. An attempt still unfinished after it keeps its lease
/// until the lease expires, and Dispatch recovers it as it recovers the attempt
/// of a worker that crashed. Either one stopping before `shutdown` ends the
/// service with its result. A listener that is lost stops the worker first, with
/// the same grace. A worker that ends has finished its attempts by itself.
async fn serve_until(
    server: impl Future<Output = Result<()>>,
    worker: impl Future<Output = Result<()>>,
    shutdown: impl Future<Output = ()>,
    stop: watch::Sender<bool>,
    grace: Duration,
) -> Result<()> {
    tokio::pin!(server, worker, shutdown);
    tokio::select! {
        result = &mut server => {
            stop.send_replace(true);
            if tokio::time::timeout(grace, &mut worker).await.is_err() {
                warn_unfinished(grace);
            }
            return result;
        }
        result = &mut worker => return result,
        () = &mut shutdown => {}
    }
    tracing::info!(
        grace_seconds = grace.as_secs(),
        "stopping: no new request or attempt is accepted, the work in flight finishes"
    );
    stop.send_replace(true);
    let (served, worked) = tokio::join!(
        tokio::time::timeout(MINIMUM_SHUTDOWN_GRACE, &mut server),
        tokio::time::timeout(grace, &mut worker),
    );
    let requests_finished = served.is_ok();
    served.unwrap_or(Ok(()))?;
    match worked {
        Ok(worked) => worked?,
        Err(_) => {
            warn_unfinished(grace);
            return Ok(());
        }
    }
    if requests_finished {
        tracing::info!("stopped");
    } else {
        tracing::warn!("stopped with a request still open; the caller has to repeat it");
    }
    Ok(())
}
/// Longest pause between attempts while the worker cannot poll.
const RETRY_MAXIMUM_DELAY: Duration = DEPLOYMENT_RECHECK_INTERVAL;

/// Pause after the given number of consecutive failures: one second, doubling,
/// capped at the deployment refresh interval.
fn retry_delay(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(5);
    Duration::from_secs(1u64 << doublings).min(RETRY_MAXIMUM_DELAY)
}

// The startup check has already succeeded before the listener is bound. Reuse
// it between bounded refreshes without caching protected transaction decisions.
//
// A failed poll does not stop the service. Each worker transaction verifies
// the activation fence and key custody itself, but its refusal cannot tell a
// moved fence from a lost connection, so the loop pauses and runs the full
// deployment check before it polls again. That check decides:
// - confirmed: poll again, and reset the pause once a poll succeeds;
// - `store-unavailable` (no connection could be opened, or a connection was
//   closed, terminated, or hit a transport error during the check): poll
//   nothing, pause longer and check again, so an outage is waited out rather
//   than ending the service;
// - any other refusal, a moved activation or changed key custody among them:
//   stop the service.
//
// When a poll processes work, the loop yields and polls again immediately so
// ready steps drain without sleeping `poll_interval`. A stop request ends the
// loop before the next poll or at its next pause; a poll or check already
// running finishes first. The loop then returns `Ok(())`, the only way it
// returns without an error.
//
// A poll sends the step it claims in a lane and does not wait for it. A lane
// that could not record its attempt fails a later poll, so the full check runs
// for it too. It does not lengthen the pause: lanes that end one after another
// would otherwise keep every other case waiting.
async fn worker_loop<C, CF, W, WF>(
    poll_interval: Duration,
    recovery_only: bool,
    stopped: watch::Receiver<bool>,
    mut check: C,
    mut tick: W,
) -> Result<()>
where
    C: FnMut() -> CF,
    CF: Future<Output = Result<()>>,
    W: FnMut() -> WF,
    WF: Future<Output = Result<bool>>,
{
    let mut next_check = Instant::now() + DEPLOYMENT_RECHECK_INTERVAL;
    let mut failures: u32 = 0;
    loop {
        if failures > 0 || Instant::now() >= next_check {
            match check().await {
                Ok(()) => next_check = Instant::now() + DEPLOYMENT_RECHECK_INTERVAL,
                Err(error) if error.code == "store-unavailable" => {
                    failures = failures.saturating_add(1);
                    let delay = retry_delay(failures);
                    tracing::warn!(
                        code = %error.code,
                        suggested_action = error.suggested_action.as_deref(),
                        retry_in_ms = delay.as_millis() as u64,
                        "deployment check could not reach the database; holding the worker"
                    );
                    if pause(delay, &stopped).await {
                        return Ok(());
                    }
                    continue;
                }
                // Failure ends the service before this poll can dispatch work.
                Err(error) => return Err(error),
            }
        }
        let mut did_work = false;
        if !recovery_only {
            if *stopped.borrow() {
                return Ok(());
            }
            // Store activation, hold, custody and audit gates are never cached.
            match tick().await {
                Ok(worked) => did_work = worked,
                Err(error) => {
                    failures = if error.code == crate::lanes::LANE_FAILED {
                        failures.max(1)
                    } else {
                        failures.saturating_add(1)
                    };
                    let delay = retry_delay(failures);
                    tracing::warn!(
                        code = %error.code,
                        retry_in_ms = delay.as_millis() as u64,
                        "worker poll failed; confirming the deployment before the next poll"
                    );
                    if pause(delay, &stopped).await {
                        return Ok(());
                    }
                    continue;
                }
            }
        }
        if failures > 0 {
            tracing::info!(failures, "worker loop resumed");
            failures = 0;
        }
        if did_work {
            if *stopped.borrow() {
                return Ok(());
            }
            tokio::task::yield_now().await;
            continue;
        }
        if pause(poll_interval, &stopped).await {
            return Ok(());
        }
    }
}

pub async fn run() -> std::process::ExitCode {
    let cli = Cli::parse();
    let declared = match registry_platform_config::declared(cli.posture.as_deref()) {
        Ok(declared) => declared,
        Err(error) => {
            eprintln!(
                "{}: {} {}",
                error.code(),
                error.message(),
                error.suggested_action()
            );
            return std::process::ExitCode::from(2);
        }
    };
    match execute(cli, declared).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Public service command tree.
pub fn command() -> clap::Command {
    Cli::command()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_host_stop_does_not_bypass_config_validation() {
        let dir = tempfile::tempdir().unwrap();
        let posture = registry_platform_config::declared(Some("development")).unwrap();
        let result = serve_from_path_until(
            dir.path().join("missing.yaml"),
            posture,
            std::future::ready(()),
        )
        .await;
        assert!(result.is_err());
    }
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn recovery_only_does_not_resolve_unavailable_event_ingress_keys() {
        let absent = tempfile::tempdir().unwrap();
        let runtime: RuntimeConfig = serde_json::from_value(serde_json::json!({
            "secretProviders":{"environment":{},"file":{"root":absent.path().canonicalize().unwrap()}},
            "database":{"runtimeUrlRef":"secret:env/COORDINATOR_TEST_DATABASE_URL","migrationUrlRef":"secret:env/COORDINATOR_TEST_DATABASE_URL"},
            "namespace":"coordinator_recovery_ingress",
            "connections":{"source":{"type":"breg","baseUrl":"http://127.0.0.1:9999","profile":"synthetic-reader",
                "authorization":{"tokenEndpoint":"http://127.0.0.1:9998/token","clientId":"synthetic-client",
                    "clientAssertionAudience":"http://127.0.0.1:9998",
                    "signingKeyRef":"secret:file/client-key","resource":"urn:example:registry","scopes":["records:read"]}}},
            "eventSources":{"registry":{
                "source":"urn:example:synthetic-event-source",
                "triggers":{"workflow":{"trigger":{"hmacSha256KeyRef":"secret:file/unavailable-event-key"}}}
            }}
        }))
        .unwrap();
        runtime.validate().unwrap();
        assert!(event_ingress_keys(&runtime, false).is_err());
        event_ingress_keys(&runtime, true).unwrap();
    }

    fn increment(counter: &AtomicUsize) {
        counter.fetch_add(1, Ordering::SeqCst);
    }

    /// A stop channel nobody will send on: the loop runs until it fails.
    fn running() -> watch::Receiver<bool> {
        watch::channel(false).1
    }

    #[tokio::test(start_paused = true)]
    async fn polls_reuse_startup_validation_until_the_fixed_refresh_deadline() {
        let checks = Arc::new(AtomicUsize::new(1));
        let ticks = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            running(),
            {
                let checks = checks.clone();
                move || {
                    increment(&checks);
                    std::future::ready(Ok(()))
                }
            },
            {
                let ticks = ticks.clone();
                move || {
                    increment(&ticks);
                    std::future::ready(Ok(false))
                }
            },
        ));
        tokio::task::yield_now().await;
        assert_eq!(ticks.load(Ordering::SeqCst), 1);
        for _ in 0..299 {
            tokio::time::advance(Duration::from_millis(100)).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(ticks.load(Ordering::SeqCst), 300);
        assert_eq!(checks.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        assert_eq!(ticks.load(Ordering::SeqCst), 301);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn busy_ticks_drain_without_waiting_poll_interval() {
        let ticks = Arc::new(AtomicUsize::new(0));
        let drained = Arc::new(tokio::sync::Notify::new());
        let begun = Instant::now();
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            running(),
            || std::future::ready(Ok(())),
            {
                let ticks = ticks.clone();
                let drained = drained.clone();
                move || {
                    let tick = ticks.fetch_add(1, Ordering::SeqCst) + 1;
                    if tick == 5 {
                        drained.notify_one();
                    }
                    std::future::ready(Ok(tick < 5))
                }
            },
        ));
        drained.notified().await;
        assert_eq!(ticks.load(Ordering::SeqCst), 5);
        assert_eq!(
            begun.elapsed(),
            Duration::ZERO,
            "consecutive non-idle ticks must drain without sleeping poll_interval"
        );
        // Once idle, the loop waits a full poll_interval before polling again.
        tokio::time::advance(Duration::from_millis(99)).await;
        tokio::task::yield_now().await;
        assert_eq!(ticks.load(Ordering::SeqCst), 5);
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(ticks.load(Ordering::SeqCst), 6);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_refresh_stops_before_the_next_worker_tick() {
        let ticks = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            running(),
            || {
                std::future::ready(Err(CoordinatorError::new(
                    "deployment-invalid",
                    "test refusal",
                )))
            },
            {
                let ticks = ticks.clone();
                move || {
                    increment(&ticks);
                    std::future::ready(Ok(false))
                }
            },
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(DEPLOYMENT_RECHECK_INTERVAL).await;
        assert_eq!(task.await.unwrap().unwrap_err().code, "deployment-invalid");
        assert_eq!(ticks.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_only_rechecks_without_ever_polling_the_worker() {
        let checks = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            true,
            running(),
            {
                let checks = checks.clone();
                move || {
                    increment(&checks);
                    std::future::ready(Ok(()))
                }
            },
            || async { panic!("recovery-only mode must never dispatch") },
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(DEPLOYMENT_RECHECK_INTERVAL).await;
        tokio::task::yield_now().await;
        assert_eq!(checks.load(Ordering::SeqCst), 1);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    fn refusal(code: &'static str) -> CoordinatorError {
        CoordinatorError::new(code, "synthetic refusal")
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_only_waits_out_an_unreachable_database_without_polling() {
        let checks = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            true,
            running(),
            {
                let checks = checks.clone();
                move || {
                    let check = checks.fetch_add(1, Ordering::SeqCst) + 1;
                    std::future::ready(if check == 1 {
                        Err(refusal("store-unavailable"))
                    } else {
                        Ok(())
                    })
                }
            },
            || async { panic!("recovery-only mode must never dispatch") },
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(DEPLOYMENT_RECHECK_INTERVAL).await;
        tokio::task::yield_now().await;
        assert_eq!(checks.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        assert!(!task.is_finished());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[test]
    fn failure_pauses_double_from_one_second_to_the_refresh_interval() {
        let seconds: Vec<u64> = [1, 2, 3, 4, 5, 6, 7, u32::MAX]
            .into_iter()
            .map(|failures| retry_delay(failures).as_secs())
            .collect();
        assert_eq!(seconds, [1, 2, 4, 8, 16, 30, 30, 30]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_tick_waits_and_confirms_the_deployment_before_the_next_tick() {
        let checks = Arc::new(AtomicUsize::new(0));
        let ticks = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            running(),
            {
                let checks = checks.clone();
                move || {
                    increment(&checks);
                    std::future::ready(Ok(()))
                }
            },
            {
                let ticks = ticks.clone();
                move || {
                    let tick = ticks.fetch_add(1, Ordering::SeqCst) + 1;
                    std::future::ready(if tick <= 2 {
                        Err(refusal("worker-unavailable"))
                    } else {
                        Ok(false)
                    })
                }
            },
        ));
        let observe = || (checks.load(Ordering::SeqCst), ticks.load(Ordering::SeqCst));
        tokio::task::yield_now().await;
        assert_eq!(observe(), (0, 1), "the first tick failed");
        for (advance, seen) in [
            (999, (0, 1)),
            (1, (1, 2)),
            (1_999, (1, 2)),
            (1, (2, 3)),
            (100, (2, 4)),
        ] {
            tokio::time::advance(Duration::from_millis(advance)).await;
            tokio::task::yield_now().await;
            assert_eq!(observe(), seen, "{advance} ms later");
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    /// Ten lanes that fail one after another each ask for a check. The next
    /// claim comes a second later each time, not after a growing pause.
    #[tokio::test(start_paused = true)]
    async fn failed_lanes_do_not_lengthen_the_pause_of_the_others() {
        let checks = Arc::new(AtomicUsize::new(0));
        let ticks = Arc::new(AtomicUsize::new(0));
        let claimed = Arc::new(tokio::sync::Notify::new());
        let begun = Instant::now();
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            running(),
            {
                let checks = checks.clone();
                move || {
                    increment(&checks);
                    std::future::ready(Ok(()))
                }
            },
            {
                let (ticks, claimed) = (ticks.clone(), claimed.clone());
                move || {
                    let tick = ticks.fetch_add(1, Ordering::SeqCst) + 1;
                    std::future::ready(if tick <= 10 {
                        Err(refusal(crate::lanes::LANE_FAILED))
                    } else {
                        claimed.notify_one();
                        Ok(false)
                    })
                }
            },
        ));
        claimed.notified().await;
        assert_eq!(begun.elapsed(), Duration::from_secs(10));
        assert_eq!(checks.load(Ordering::SeqCst), 10);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreachable_database_holds_every_tick_until_the_deployment_is_confirmed() {
        let checks = Arc::new(AtomicUsize::new(0));
        let ticks = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            running(),
            {
                let checks = checks.clone();
                move || {
                    let check = checks.fetch_add(1, Ordering::SeqCst) + 1;
                    std::future::ready(if check <= 2 {
                        Err(refusal("store-unavailable"))
                    } else {
                        Ok(())
                    })
                }
            },
            {
                let ticks = ticks.clone();
                move || {
                    let tick = ticks.fetch_add(1, Ordering::SeqCst) + 1;
                    std::future::ready(if tick == 1 {
                        Err(refusal("worker-unavailable"))
                    } else {
                        Ok(false)
                    })
                }
            },
        ));
        let observe = || (checks.load(Ordering::SeqCst), ticks.load(Ordering::SeqCst));
        tokio::task::yield_now().await;
        assert_eq!(observe(), (0, 1));
        for (advance, seen) in [
            (1_000, (1, 1)),
            (2_000, (2, 1)),
            (3_999, (2, 1)),
            (1, (3, 2)),
            (100, (3, 3)),
        ] {
            tokio::time::advance(Duration::from_millis(advance)).await;
            tokio::task::yield_now().await;
            assert_eq!(observe(), seen, "{advance} ms later");
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn a_moved_fence_found_after_a_failed_tick_stops_the_service() {
        let ticks = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            running(),
            || std::future::ready(Err(refusal("deployment.refused"))),
            {
                let ticks = ticks.clone();
                move || {
                    increment(&ticks);
                    std::future::ready(Err(refusal("worker-unavailable")))
                }
            },
        ));
        assert_eq!(task.await.unwrap().unwrap_err().code, "deployment.refused");
        assert_eq!(ticks.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_finishes_the_poll_in_flight_and_polls_nothing_more() {
        let (stop, stopped) = watch::channel(false);
        let started = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            stopped,
            || std::future::ready(Ok(())),
            {
                let (started, finished) = (started.clone(), finished.clone());
                move || {
                    let (started, finished) = (started.clone(), finished.clone());
                    async move {
                        increment(&started);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        increment(&finished);
                        Ok(true)
                    }
                }
            },
        ));
        tokio::task::yield_now().await;
        assert_eq!(started.load(Ordering::SeqCst), 1);
        stop.send_replace(true);
        let begun = Instant::now();
        task.await.unwrap().unwrap();
        assert_eq!(begun.elapsed(), Duration::from_secs(5));
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(finished.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_during_a_failure_pause_ends_the_loop_without_another_check() {
        let (stop, stopped) = watch::channel(false);
        let checks = Arc::new(AtomicUsize::new(0));
        let ticks = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            stopped,
            {
                let checks = checks.clone();
                move || {
                    increment(&checks);
                    std::future::ready(Ok(()))
                }
            },
            {
                let ticks = ticks.clone();
                move || {
                    increment(&ticks);
                    std::future::ready(Err(refusal("worker-unavailable")))
                }
            },
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(500)).await;
        stop.send_replace(true);
        let begun = Instant::now();
        task.await.unwrap().unwrap();
        assert_eq!(begun.elapsed(), Duration::ZERO);
        assert_eq!(checks.load(Ordering::SeqCst), 0);
        assert_eq!(ticks.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_requested_during_a_check_leases_nothing() {
        let (stop, stopped) = watch::channel(false);
        let stop = Arc::new(stop);
        let ticks = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            false,
            stopped,
            {
                let stop = stop.clone();
                move || {
                    stop.send_replace(true);
                    std::future::ready(Ok(()))
                }
            },
            {
                let ticks = ticks.clone();
                move || {
                    let tick = ticks.fetch_add(1, Ordering::SeqCst) + 1;
                    std::future::ready(if tick == 1 {
                        Err(refusal("worker-unavailable"))
                    } else {
                        Ok(false)
                    })
                }
            },
        ));
        task.await.unwrap().unwrap();
        assert_eq!(ticks.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_ends_recovery_only_between_checks() {
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(worker_loop(
            Duration::from_millis(100),
            true,
            stopped,
            || std::future::ready(Ok(())),
            || async { panic!("recovery-only mode must never dispatch") },
        ));
        tokio::task::yield_now().await;
        stop.send_replace(true);
        task.await.unwrap().unwrap();
    }

    /// The time that the lanes get in these tests.
    const GRACE: Duration = Duration::from_secs(21);

    #[tokio::test(start_paused = true)]
    async fn shutdown_stops_the_listener_and_waits_for_the_attempt_in_flight() {
        let (stop, stopped) = watch::channel(false);
        let listener_stopped = Arc::new(AtomicBool::new(false));
        let attempt_finished = Arc::new(AtomicBool::new(false));
        let server = {
            let (stopped, listener_stopped) = (stopped.clone(), listener_stopped.clone());
            async move {
                stop_requested(stopped).await;
                listener_stopped.store(true, Ordering::SeqCst);
                Ok(())
            }
        };
        let worker = {
            let attempt_finished = attempt_finished.clone();
            async move {
                stop_requested(stopped).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
                attempt_finished.store(true, Ordering::SeqCst);
                Ok(())
            }
        };
        let begun = Instant::now();
        serve_until(
            server,
            worker,
            tokio::time::sleep(Duration::from_secs(1)),
            stop,
            GRACE,
        )
        .await
        .unwrap();
        assert_eq!(begun.elapsed(), Duration::from_secs(6));
        assert!(listener_stopped.load(Ordering::SeqCst));
        assert!(attempt_finished.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_leaves_an_unfinished_attempt_to_lease_expiry_after_the_grace() {
        let (stop, stopped) = watch::channel(false);
        let begun = Instant::now();
        serve_until(
            async {
                stop_requested(stopped).await;
                Ok(())
            },
            std::future::pending(),
            std::future::ready(()),
            stop,
            GRACE,
        )
        .await
        .unwrap();
        assert_eq!(begun.elapsed(), GRACE);
    }

    /// The longer time is for the lanes. A client that reads slowly gets the
    /// usual time, and a stop ends as soon as the lanes are done.
    #[tokio::test(start_paused = true)]
    async fn a_slow_client_does_not_use_the_time_of_the_lanes() {
        for (call, stopped_after) in [(1, 15), (18, 18), (40, 21)] {
            let (stop, stopped) = watch::channel(false);
            let begun = Instant::now();
            serve_until(
                std::future::pending(),
                async {
                    stop_requested(stopped).await;
                    tokio::time::sleep(Duration::from_secs(call)).await;
                    Ok(())
                },
                std::future::ready(()),
                stop,
                GRACE,
            )
            .await
            .unwrap();
            assert_eq!(begun.elapsed(), Duration::from_secs(stopped_after));
        }
    }

    /// A listener that is lost ends the service, but not before the attempts in
    /// flight had their time.
    #[tokio::test(start_paused = true)]
    async fn a_lost_listener_lets_the_worker_finish() {
        let (stop, stopped) = watch::channel(false);
        let begun = Instant::now();
        let finished = Arc::new(AtomicBool::new(false));
        let error = serve_until(
            std::future::ready(Err(refusal("listener-unavailable"))),
            async {
                stop_requested(stopped).await;
                tokio::time::sleep(Duration::from_secs(4)).await;
                finished.store(true, Ordering::SeqCst);
                Ok(())
            },
            std::future::pending(),
            stop,
            GRACE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "listener-unavailable");
        assert!(finished.load(Ordering::SeqCst));
        assert_eq!(begun.elapsed(), Duration::from_secs(4));

        let (stop, _stopped) = watch::channel(false);
        let begun = Instant::now();
        serve_until(
            std::future::ready(Err(refusal("listener-unavailable"))),
            std::future::pending(),
            std::future::pending(),
            stop,
            GRACE,
        )
        .await
        .unwrap_err();
        assert_eq!(begun.elapsed(), GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn the_lanes_finish_whatever_ends_the_loop() {
        let drain = |seconds| tokio::time::sleep(Duration::from_secs(seconds));
        let begun = Instant::now();
        finish_lanes(std::future::ready(Ok(())), drain(40), GRACE)
            .await
            .unwrap();
        assert_eq!(
            begun.elapsed(),
            Duration::from_secs(40),
            "the caller bounds a stop"
        );

        let begun = Instant::now();
        let error = finish_lanes(
            std::future::ready(Err(refusal("activation-changed"))),
            drain(4),
            GRACE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "activation-changed");
        assert_eq!(begun.elapsed(), Duration::from_secs(4));

        let begun = Instant::now();
        finish_lanes(
            std::future::ready(Err(refusal("activation-changed"))),
            drain(40),
            GRACE,
        )
        .await
        .unwrap_err();
        assert_eq!(begun.elapsed(), GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_crash_of_the_loop_ends_the_service_after_its_lanes() {
        let begun = Instant::now();
        let error = finish_lanes(
            async {
                tokio::task::yield_now().await;
                panic!("synthetic crash of the worker loop");
            },
            tokio::time::sleep(Duration::from_secs(4)),
            GRACE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "worker-unavailable");
        assert_eq!(begun.elapsed(), Duration::from_secs(4));
    }

    #[tokio::test(start_paused = true)]
    async fn a_worker_failure_before_shutdown_still_stops_the_service_with_its_error() {
        let (stop, stopped) = watch::channel(false);
        let error = serve_until(
            async {
                stop_requested(stopped).await;
                Ok(())
            },
            std::future::ready(Err(refusal("deployment.refused"))),
            std::future::pending(),
            stop,
            GRACE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "deployment.refused");
    }

    #[tokio::test(start_paused = true)]
    async fn a_listener_failure_during_shutdown_is_reported() {
        let (stop, stopped) = watch::channel(false);
        let error = serve_until(
            {
                let stopped = stopped.clone();
                async {
                    stop_requested(stopped).await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    Err(refusal("listener-unavailable"))
                }
            },
            async {
                stop_requested(stopped).await;
                Ok(())
            },
            std::future::ready(()),
            stop,
            GRACE,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "listener-unavailable");
    }

    #[tokio::test(start_paused = true)]
    async fn the_calendar_is_swept_on_its_own_interval() {
        let sweeps = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(sweep_loop(Duration::from_secs(1), false, running(), {
            let sweeps = sweeps.clone();
            move || {
                increment(&sweeps);
                std::future::ready(false)
            }
        }));
        tokio::task::yield_now().await;
        assert_eq!(sweeps.load(Ordering::SeqCst), 1);
        for (advance, seen) in [(999, 1), (1, 2), (1_000, 3)] {
            tokio::time::advance(Duration::from_millis(advance)).await;
            tokio::task::yield_now().await;
            assert_eq!(sweeps.load(Ordering::SeqCst), seen, "{advance} ms later");
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_calendar_check_backs_off_like_a_failed_poll() {
        let sweeps = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(sweep_loop(Duration::from_secs(1), false, running(), {
            let sweeps = sweeps.clone();
            move || {
                let sweep = sweeps.fetch_add(1, Ordering::SeqCst) + 1;
                std::future::ready(sweep <= 3)
            }
        }));
        tokio::task::yield_now().await;
        assert_eq!(
            sweeps.load(Ordering::SeqCst),
            1,
            "the first sweep was refused"
        );
        for (advance, seen) in [
            (999, 1),
            (1, 2),
            (1_999, 2),
            (1, 3),
            (3_999, 3),
            (1, 4),
            (1_000, 5),
        ] {
            tokio::time::advance(Duration::from_millis(advance)).await;
            tokio::task::yield_now().await;
            assert_eq!(sweeps.load(Ordering::SeqCst), seen, "{advance} ms later");
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn recovery_only_never_sweeps_the_calendar() {
        sweep_loop(Duration::from_secs(1), true, running(), || async {
            panic!("recovery-only mode must never admit")
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_finishes_the_calendar_sweep_in_flight_and_sweeps_nothing_more() {
        let (stop, stopped) = watch::channel(false);
        let started = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(sweep_loop(Duration::from_secs(1), false, stopped, {
            let (started, finished) = (started.clone(), finished.clone());
            move || {
                let (started, finished) = (started.clone(), finished.clone());
                async move {
                    increment(&started);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    increment(&finished);
                    false
                }
            }
        }));
        tokio::task::yield_now().await;
        stop.send_replace(true);
        let begun = Instant::now();
        task.await.unwrap();
        assert_eq!(begun.elapsed(), Duration::from_secs(5));
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(finished.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_worker_failure_ends_the_service_without_waiting_for_the_calendar() {
        let error = alongside(
            std::future::ready(Err(refusal("deployment.refused"))),
            std::future::pending(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "deployment.refused");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_worker_waits_for_the_calendar_sweep_in_flight() {
        let finished = Arc::new(AtomicBool::new(false));
        let begun = Instant::now();
        alongside(std::future::ready(Ok(())), {
            let finished = finished.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                finished.store(true, Ordering::SeqCst);
            }
        })
        .await
        .unwrap();
        assert_eq!(begun.elapsed(), Duration::from_secs(3));
        assert!(finished.load(Ordering::SeqCst));
        // A calendar that stops first still leaves the worker its own stop.
        let begun = Instant::now();
        alongside(
            async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Err(refusal("worker-unavailable"))
            },
            std::future::ready(()),
        )
        .await
        .unwrap_err();
        assert_eq!(begun.elapsed(), Duration::from_secs(2));
    }

    #[cfg(feature = "postgres-test")]
    #[tokio::test]
    #[ignore = "requires dedicated disposable PostgreSQL 17+ via COORDINATOR_TEST_DATABASE_URL"]
    async fn activation_changes_fence_real_worker_transactions_before_the_cached_refresh() {
        use crate::{protocol::CallOutcome, protocol::CallRequest, store::Store};

        struct NoCalls;
        #[async_trait::async_trait]
        impl AdapterSet for NoCalls {
            fn binding_digest(&self) -> &str {
                "synthetic-binding"
            }
            async fn call(&self, _: &CallRequest) -> CallOutcome {
                panic!("this isolated idle-worker fixture must never call a product")
            }
        }

        let url = std::env::var("COORDINATOR_TEST_DATABASE_URL")
            .expect("a dedicated disposable PostgreSQL database is required");
        let namespace = format!("coordinator_{}", uuid::Uuid::new_v4().simple());
        let store = Store::connect(&url, &namespace).await.unwrap();
        store.migrate().await.unwrap();
        let client = store.client().await.unwrap();
        client
            .execute(
                "UPDATE control SET active_flows_digest=$1 WHERE id",
                &[&"synthetic-current-workflows"],
            )
            .await
            .unwrap();
        let store = Arc::new(store.with_workflows_digest("synthetic-current-workflows".into()));
        let worker = Worker::new(store, Arc::new(NoCalls));
        assert!(!worker.tick().await.unwrap());
        client
            .execute(
                "UPDATE control SET active_flows_digest=$1 WHERE id",
                &[&"synthetic-replacement-workflows"],
            )
            .await
            .unwrap();
        // The worker transaction itself refuses the moved activation.
        assert_eq!(worker.tick().await.unwrap_err().code, "worker-unavailable");
        // The loop then confirms the deployment before any further tick, and
        // the moved activation it finds stops the service.
        let ticks = AtomicUsize::new(0);
        let error = worker_loop(
            Duration::from_millis(100),
            false,
            running(),
            || async {
                let row = client
                    .query_one("SELECT active_flows_digest FROM control WHERE id", &[])
                    .await
                    .unwrap();
                let active: String = row.get(0);
                if active == "synthetic-current-workflows" {
                    Ok(())
                } else {
                    Err(refusal("deployment.refused"))
                }
            },
            || {
                increment(&ticks);
                worker.tick()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "deployment.refused");
        assert_eq!(ticks.load(Ordering::SeqCst), 1);
    }
}
