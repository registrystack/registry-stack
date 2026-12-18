// SPDX-License-Identifier: Apache-2.0

//! A bounded-concurrency worker that drains due jobs and then polls.

use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinSet;

use super::dispatcher::{ClaimMaintenance, DispatchOutcome, Dispatcher};
use super::store::{DispatchEvent, DispatchStore, DispatchTransport};
use crate::outcome::DispatchError;

/// Default minimum interval between lapsed-lease recovery and expiry-sweep
/// runs inside a worker loop.
pub const DEFAULT_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(2);

/// Decides when the next claim iteration in a worker loop should run
/// lapsed-lease recovery and the undispatched-job expiry sweep.
///
/// The first call after creation returns [`ClaimMaintenance::Run`] immediately;
/// subsequent calls return [`ClaimMaintenance::Skip`] until `interval` has
/// elapsed since the previous run. Safe to share across concurrent worker
/// lanes so at most one lane runs maintenance per interval.
#[derive(Debug)]
pub struct MaintenanceCadence {
    interval: Duration,
    last_run: Mutex<Option<Instant>>,
}

impl MaintenanceCadence {
    #[must_use]
    pub const fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_run: Mutex::new(None),
        }
    }

    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Return [`ClaimMaintenance::Run`] on the first call or once `interval`
    /// has elapsed since the previous run, and [`ClaimMaintenance::Skip`]
    /// otherwise.
    #[must_use]
    pub fn next_claim(&self) -> ClaimMaintenance {
        self.next_claim_at(Instant::now())
    }

    /// Deterministic counterpart of [`Self::next_claim`] for a caller-supplied
    /// monotonic instant.
    #[must_use]
    pub fn next_claim_at(&self, now: Instant) -> ClaimMaintenance {
        let mut last_run = self
            .last_run
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let due = match *last_run {
            None => true,
            Some(previous) => now.saturating_duration_since(previous) >= self.interval,
        };
        if due {
            *last_run = Some(now);
            ClaimMaintenance::Run
        } else {
            ClaimMaintenance::Skip
        }
    }
}

/// How one worker drains and polls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkerConfig {
    /// The most sends one worker runs at once.
    pub concurrency: NonZeroUsize,
    /// How long the worker waits after a drain finds no due job.
    pub idle_poll: Duration,
}

/// Runs [`Dispatcher::dispatch_once_with_maintenance`] on `concurrency` lanes
/// until no job is due, then waits `idle_poll` or for shutdown.
///
/// Lapsed-lease recovery and the undispatched-job expiry sweep run on the
/// first claim and then at most once per maintenance interval (defaulting to
/// [`DEFAULT_MAINTENANCE_INTERVAL`]) across all lanes of the worker.
pub struct DispatchWorker<S: DispatchStore, T> {
    dispatcher: Dispatcher<S>,
    transport: Arc<T>,
    config: WorkerConfig,
    maintenance: Arc<MaintenanceCadence>,
}

impl<S, T> DispatchWorker<S, T>
where
    S: DispatchStore,
    T: DispatchTransport<Job = S::Job, Detail = S::Detail> + 'static,
{
    #[must_use]
    pub fn new(dispatcher: Dispatcher<S>, transport: Arc<T>, config: WorkerConfig) -> Self {
        Self {
            dispatcher,
            transport,
            config,
            maintenance: Arc::new(MaintenanceCadence::new(DEFAULT_MAINTENANCE_INTERVAL)),
        }
    }

    /// Override the minimum interval between lapsed-lease recovery and
    /// expiry-sweep runs across this worker's lanes. The default is
    /// [`DEFAULT_MAINTENANCE_INTERVAL`]. Passing [`Duration::ZERO`] runs
    /// maintenance on every claim.
    #[must_use]
    pub fn with_maintenance_interval(mut self, interval: Duration) -> Self {
        self.maintenance = Arc::new(MaintenanceCadence::new(interval));
        self
    }

    /// The minimum interval between maintenance runs across this worker's
    /// lanes.
    #[must_use]
    pub fn maintenance_interval(&self) -> Duration {
        self.maintenance.interval()
    }

    /// Dispatch due jobs on every lane until each lane finds none, fails, or
    /// sees shutdown, and return how many jobs moved. A lane that fails
    /// reports [`DispatchEvent::IterationFailed`] and stops for this drain.
    pub async fn drain(&self, shutdown: &watch::Receiver<bool>) -> usize {
        let dispatcher = self.dispatcher.clone();
        let transport = Arc::clone(&self.transport);
        let failure_dispatcher = self.dispatcher.clone();
        drain_lanes(
            self.config.concurrency,
            &self.maintenance,
            shutdown,
            move |maintenance| {
                let dispatcher = dispatcher.clone();
                let transport = Arc::clone(&transport);
                async move {
                    dispatcher
                        .dispatch_once_with_maintenance(transport.as_ref(), maintenance)
                        .await
                }
            },
            move || {
                failure_dispatcher
                    .store()
                    .operational_event(DispatchEvent::IterationFailed);
            },
        )
        .await
    }

    /// Drain, then poll, until `shutdown` turns true or its sender closes.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                return;
            }
            self.drain(&shutdown).await;
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                () = tokio::time::sleep(self.config.idle_poll) => {}
            }
        }
    }
}

async fn drain_lanes<D, DFut, F>(
    concurrency: NonZeroUsize,
    maintenance: &Arc<MaintenanceCadence>,
    shutdown: &watch::Receiver<bool>,
    dispatch_once: D,
    on_failure: F,
) -> usize
where
    D: Fn(ClaimMaintenance) -> DFut + Send + Sync + 'static,
    DFut: Future<Output = Result<DispatchOutcome, DispatchError>> + Send,
    F: Fn() + Send + Sync + 'static,
{
    let dispatch_once = Arc::new(dispatch_once);
    let on_failure = Arc::new(on_failure);
    let mut lanes = JoinSet::new();
    for _ in 0..concurrency.get() {
        let dispatch_once = Arc::clone(&dispatch_once);
        let on_failure = Arc::clone(&on_failure);
        let maintenance = Arc::clone(maintenance);
        let shutdown = shutdown.clone();
        lanes.spawn(async move {
            let mut moved = 0_usize;
            while !*shutdown.borrow() {
                let mode = maintenance.next_claim();
                match dispatch_once(mode).await {
                    Ok(DispatchOutcome::Idle) => break,
                    Ok(_) => moved += 1,
                    Err(_) => {
                        on_failure();
                        break;
                    }
                }
            }
            moved
        });
    }
    let mut moved = 0;
    while let Some(lane) = lanes.join_next().await {
        match lane {
            Ok(count) => moved += count,
            Err(_) => on_failure(),
        }
    }
    moved
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn maintenance_cadence_runs_first_skips_within_interval_and_runs_after_interval() {
        let interval = Duration::from_secs(2);
        let cadence = MaintenanceCadence::new(interval);
        let start = Instant::now();

        assert_eq!(cadence.next_claim_at(start), ClaimMaintenance::Run);
        assert_eq!(cadence.next_claim_at(start), ClaimMaintenance::Skip);
        assert_eq!(
            cadence.next_claim_at(start + Duration::from_millis(1_999)),
            ClaimMaintenance::Skip
        );
        assert_eq!(
            cadence.next_claim_at(start + interval),
            ClaimMaintenance::Run
        );
        assert_eq!(
            cadence.next_claim_at(start + interval + Duration::from_millis(1)),
            ClaimMaintenance::Skip
        );
        assert_eq!(
            cadence.next_claim_at(start + interval * 2),
            ClaimMaintenance::Run
        );
    }

    #[test]
    fn zero_maintenance_interval_runs_on_every_claim() {
        let cadence = MaintenanceCadence::new(Duration::ZERO);
        let start = Instant::now();
        for _ in 0..5 {
            assert_eq!(cadence.next_claim_at(start), ClaimMaintenance::Run);
        }
    }

    #[tokio::test]
    async fn multi_lane_drain_runs_maintenance_once_per_interval_across_all_lanes() {
        let interval = Duration::from_millis(80);
        let maintenance = Arc::new(MaintenanceCadence::new(interval));
        let remaining = Arc::new(AtomicUsize::new(20));
        let modes = Arc::new(Mutex::new(Vec::new()));
        let (_shutdown_tx, shutdown) = watch::channel(false);

        let drain_once = |remaining: Arc<AtomicUsize>,
                          modes: Arc<Mutex<Vec<ClaimMaintenance>>>,
                          maintenance: Arc<MaintenanceCadence>,
                          shutdown: watch::Receiver<bool>| async move {
            drain_lanes(
                NonZeroUsize::new(8).expect("eight lanes"),
                &maintenance,
                &shutdown,
                move |mode| {
                    modes.lock().expect("modes lock").push(mode);
                    let remaining = Arc::clone(&remaining);
                    async move {
                        let got = remaining
                            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
                        if got.is_ok() {
                            Ok(DispatchOutcome::Delivered)
                        } else {
                            Ok(DispatchOutcome::Idle)
                        }
                    }
                },
                || {},
            )
            .await
        };

        // First drain: 20 deliveries + 8 idle exits across 8 lanes; exactly 1 Run.
        let moved = drain_once(
            Arc::clone(&remaining),
            Arc::clone(&modes),
            Arc::clone(&maintenance),
            shutdown.clone(),
        )
        .await;
        assert_eq!(moved, 20);
        {
            let recorded = modes.lock().expect("modes lock");
            assert_eq!(recorded.len(), 28);
            assert_eq!(recorded[0], ClaimMaintenance::Run);
            assert_eq!(
                recorded
                    .iter()
                    .filter(|mode| **mode == ClaimMaintenance::Run)
                    .count(),
                1
            );
        }

        // Immediate follow-up drain within the interval: all 8 lanes Skip.
        modes.lock().expect("modes lock").clear();
        let moved = drain_once(
            Arc::clone(&remaining),
            Arc::clone(&modes),
            Arc::clone(&maintenance),
            shutdown.clone(),
        )
        .await;
        assert_eq!(moved, 0);
        {
            let recorded = modes.lock().expect("modes lock");
            assert_eq!(recorded.len(), 8);
            assert!(recorded.iter().all(|mode| *mode == ClaimMaintenance::Skip));
        }

        // Once the maintenance interval elapses: exactly 1 lane Runs again.
        modes.lock().expect("modes lock").clear();
        tokio::time::sleep(interval + Duration::from_millis(20)).await;
        let moved = drain_once(
            Arc::clone(&remaining),
            Arc::clone(&modes),
            Arc::clone(&maintenance),
            shutdown,
        )
        .await;
        assert_eq!(moved, 0);
        {
            let recorded = modes.lock().expect("modes lock");
            assert_eq!(recorded.len(), 8);
            assert_eq!(
                recorded
                    .iter()
                    .filter(|mode| **mode == ClaimMaintenance::Run)
                    .count(),
                1
            );
        }
    }
}
