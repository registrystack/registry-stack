// SPDX-License-Identifier: Apache-2.0
//! Keep each member serving without letting one failure stop its peers.
//!
//! Nothing here knows how an instance runs. A member says how to start one,
//! when it serves and how it ended, so an instance can be a runtime of this
//! process or a process of its own under the same rules.

use std::{collections::HashMap, future::Future, pin::Pin, time::Duration};
use tokio::{
    sync::watch,
    task::{Id, JoinSet},
    time::Instant,
};

/// Turns true once, when the host wants every member to stop.
pub(super) type Stop = watch::Receiver<bool>;
type Pending<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub(super) struct Member {
    pub name: &'static str,
    /// How long the host waits for this member after a stop request. Without a
    /// limit it waits until the member has ended, since ending it would cut
    /// its work short. The service manager's own timeout is then the last one.
    pub stop_within: Option<Duration>,
    pub start: Box<dyn FnMut(Stop) -> Instance + Send>,
}

pub(super) struct Instance {
    /// Resolves once this instance has answered on its own listener.
    pub served: Pending<()>,
    pub ended: Pending<Ended>,
}

pub(super) struct Ended {
    /// The member's own account of a failure.
    pub result: Result<(), String>,
    /// Whether nothing the instance started is still running or was killed at
    /// its bound. Another one is never started beside the remains of the last,
    /// and a stop that cut some off may have lost an audit entry.
    pub clean: bool,
}

/// When to try a failed member again. It is tried without end, so it recovers
/// by itself once its database or activated package is repaired.
#[derive(Clone, Copy)]
pub(super) struct Restarts {
    pub first_delay: Duration,
    pub longest_delay: Duration,
    /// Consecutive failures above this are logged as errors, also when each
    /// instance had served.
    pub tolerated: u32,
    /// How long an instance must have served for its failure to count alone.
    pub stable: Duration,
}

impl Restarts {
    /// Four failures take about fifteen seconds, enough for a dependency that
    /// is only restarting.
    pub(super) const HOST: Self = Self {
        first_delay: Duration::from_secs(1),
        longest_delay: Duration::from_secs(60),
        tolerated: 4,
        stable: Duration::from_secs(60),
    };

    /// The pause after this many consecutive failures.
    fn delay(&self, failures: u32) -> Duration {
        let doubled = 2u32.saturating_pow(failures.saturating_sub(1));
        self.first_delay
            .saturating_mul(doubled)
            .min(self.longest_delay)
    }
}

/// How long past the largest limit of a member the host waits. It covers
/// shutting that member's runtime down, or reaping its process, and reporting
/// how it ended.
const DRAIN_MARGIN: Duration = Duration::from_secs(8);

/// The longest these members keep the host after a stop request.
pub(super) fn drain_bound(members: impl Iterator<Item = Duration>) -> Duration {
    members.max().unwrap_or_default() + DRAIN_MARGIN
}

/// How often an instance that neither serves nor ends is reported. It may be
/// waiting for something outside this host, so it is not ended.
const SILENT: Duration = Duration::from_secs(60);

enum End {
    Stopped(Result<(), String>),
    /// A failure this process cannot repair, so every member has to stop.
    Fatal(String),
}

/// Run every member until `requested` resolves or none is left. A member that
/// cannot be started again in this process stops its peers and is the result,
/// so whatever runs the host starts afresh.
pub(super) async fn supervise(
    members: Vec<Member>,
    restarts: Restarts,
    requested: impl Future<Output = ()>,
) -> Result<(), String> {
    let drain = drain_bound(members.iter().filter_map(|member| member.stop_within));
    let (stop, stopping) = watch::channel(false);
    let mut running = Running::default();
    let mut tasks = JoinSet::new();
    for member in members {
        let (name, limited) = (member.name, member.stop_within.is_some());
        let task = tasks.spawn(keep(member, stopping.clone(), restarts));
        running.0.insert(task.id(), (name, limited));
    }
    let mut outcome = Ok(());
    tokio::pin!(requested);
    loop {
        tokio::select! {
            ended = tasks.join_next_with_id() => match ended.map(|ended| running.remove(ended)) {
                Some((name, End::Fatal(reason) | End::Stopped(Err(reason)))) => {
                    outcome = outcome.and(Err(format!("{name}: {reason}")));
                    break;
                }
                Some((_, End::Stopped(Ok(())))) => {}
                None => return outcome,
            },
            () = &mut requested => break,
        }
    }
    // First of all, so that nothing the host does can hold it up.
    stop.send_replace(true);
    tracing::info!(members = ?running.names(), "stopping");
    let deadline = tokio::time::sleep(drain);
    tokio::pin!(deadline);
    let mut late = false;
    loop {
        // Past the deadline only a member without a limit is waited for.
        if late && running.only_limited() {
            let left = running.names().join(", ");
            return outcome.and(Err(format!("shutdown timeout while stopping {left}")));
        }
        tokio::select! {
            ended = tasks.join_next_with_id() => match ended.map(|ended| running.remove(ended)) {
                Some((name, End::Stopped(result))) => {
                    if let Err(reason) = result {
                        tracing::error!(product = name, %reason, "failed while stopping");
                        outcome = outcome.and(Err(format!("{name}: {reason}")));
                    }
                }
                Some((name, End::Fatal(reason))) => {
                    outcome = outcome.and(Err(format!("{name}: {reason}")));
                }
                None => return outcome,
            },
            () = &mut deadline, if !late => {
                late = true;
                tracing::warn!(members = ?running.names(), "still stopping past the limit of the others");
            }
        }
    }
}

/// The members that have not ended, by the task that supervises each, with
/// whether the host waits only so long for it.
#[derive(Default)]
struct Running(HashMap<Id, (&'static str, bool)>);

impl Running {
    /// Take the member of an ended task off, also when the task panicked.
    fn remove(&mut self, ended: Result<(Id, End), tokio::task::JoinError>) -> (&'static str, End) {
        let (id, end) = ended.unwrap_or_else(|error| {
            let end = End::Fatal("its supervision failed".to_owned());
            (error.id(), end)
        });
        let name = self.0.remove(&id).map_or("a member", |(name, _)| name);
        (name, end)
    }

    fn names(&self) -> Vec<&'static str> {
        let mut names = self.0.values().map(|(name, _)| *name).collect::<Vec<_>>();
        names.sort_unstable();
        names
    }

    fn only_limited(&self) -> bool {
        !self.0.is_empty() && self.0.values().all(|(_, limited)| *limited)
    }
}

/// Run one member, starting it again whenever it ends without being asked. This
/// holds for its first instance too: after a reboot, one dependency that is not
/// up yet must not keep every peer down.
async fn keep(mut member: Member, stop: Stop, restarts: Restarts) -> End {
    let product = member.name;
    let (mut failures, mut restarted) = (0u32, 0u64);
    loop {
        let Instance {
            mut served,
            mut ended,
        } = (member.start)(stop.clone());
        let mut serving_since: Option<Instant> = None;
        let started = Instant::now();
        let mut silent = tokio::time::interval_at(started + SILENT, SILENT);
        let ended = loop {
            tokio::select! {
                biased;
                ended = &mut ended => break ended,
                () = &mut served, if serving_since.is_none() => {
                    serving_since = Some(Instant::now());
                    tracing::info!(product, restarts = restarted, "serving");
                }
                _ = silent.tick(), if serving_since.is_none() && !*stop.borrow() => {
                    tracing::error!(
                        product,
                        restarts = restarted,
                        started_seconds_ago = started.elapsed().as_secs(),
                        "started but is not serving; waiting for it, its peers are unaffected"
                    );
                }
            }
        };
        if *stop.borrow() {
            const LEFT: &str =
                "was cut off with work still running, so an audit entry may be missing";
            return End::Stopped(match ended.result {
                // The request found it still starting, or failing to.
                Err(reason) if ended.clean && serving_since.is_none() => {
                    tracing::warn!(product, %reason, "stopped before it had served");
                    Ok(())
                }
                result if ended.clean => result,
                Ok(()) => Err(LEFT.to_owned()),
                Err(reason) => Err(format!("{reason}; {LEFT}")),
            });
        }
        let reason = match ended.result {
            Ok(()) => "stopped without being asked to".to_owned(),
            Err(reason) => reason,
        };
        if !ended.clean {
            // Said now: the peers may take minutes to stop before the host
            // ends with this reason.
            tracing::error!(
                product,
                %reason,
                restarts = restarted,
                "failed and left work running that a new instance could collide with; stopping every product"
            );
            return End::Fatal(format!("{reason}; it cannot be restarted in this process"));
        }
        if serving_since.is_some_and(|since| since.elapsed() >= restarts.stable) {
            failures = 0;
        }
        failures = failures.saturating_add(1);
        restarted += 1;
        let delay = restarts.delay(failures);
        let retry_in_ms = delay.as_millis() as u64;
        // Operators raise alerts on the texts of both errors.
        if failures > restarts.tolerated {
            tracing::error!(
                product,
                %reason,
                consecutive_failures = failures,
                restarts = restarted,
                retry_in_ms,
                "keeps failing and is not serving; restarting it, its peers are unaffected"
            );
        } else if serving_since.is_none() {
            tracing::error!(
                product,
                %reason,
                consecutive_failures = failures,
                restarts = restarted,
                retry_in_ms,
                "failed to start and is not serving; trying again, its peers are unaffected"
            );
        } else {
            tracing::warn!(
                product,
                %reason,
                consecutive_failures = failures,
                restarts = restarted,
                retry_in_ms,
                "failed; restarting it, its peers are unaffected"
            );
        }
        if requested_within(delay, stop.clone()).await {
            return End::Stopped(Ok(()));
        }
    }
}

async fn requested_within(delay: Duration, mut stop: Stop) -> bool {
    tokio::time::timeout(delay, stop.wait_for(|stop| *stop))
        .await
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        sync::{
            atomic::{AtomicU32, Ordering},
            Arc, Mutex,
        },
    };

    const TEST: Restarts = Restarts::HOST;
    const DRAIN: Duration = Duration::from_secs(40);

    /// How one fake instance behaves.
    #[derive(Clone, Copy)]
    enum Life {
        FailsToStart,
        ServesThenFails(Duration),
        ServesThenReturns(Duration),
        LeavesWork,
        /// Neither serves nor ends until asked to stop.
        Hangs,
        /// Is still starting when asked to stop, and then fails.
        FailsOnceAsked,
        ServesAndFailsOnceAsked,
        /// Serves until asked to stop, then takes this long.
        Serves(Duration),
        /// Serves until asked to stop, and is then cut off.
        ServesAndIsCutOff,
    }

    /// A member that lives each life in turn and repeats the last one. The
    /// counter tells how many instances started.
    fn member(name: &'static str, lives: &[Life]) -> (Member, Arc<AtomicU32>) {
        let started = Arc::new(AtomicU32::new(0));
        let count = started.clone();
        let mut lives = lives.iter().copied().collect::<VecDeque<_>>();
        let start = move |mut stop: Stop| {
            count.fetch_add(1, Ordering::SeqCst);
            let life = lives[0];
            if lives.len() > 1 {
                lives.pop_front();
            }
            let served: Pending<()> = match life {
                Life::FailsToStart | Life::Hangs | Life::FailsOnceAsked => {
                    Box::pin(std::future::pending())
                }
                _ => Box::pin(std::future::ready(())),
            };
            let ended = async move {
                let failed = |reason: &str, clean| Ended {
                    result: Err(reason.to_owned()),
                    clean,
                };
                match life {
                    Life::FailsToStart => failed("no database", true),
                    Life::ServesThenFails(after) => {
                        tokio::time::sleep(after).await;
                        failed("worker stopped", true)
                    }
                    Life::ServesThenReturns(after) => {
                        tokio::time::sleep(after).await;
                        Ended {
                            result: Ok(()),
                            clean: true,
                        }
                    }
                    Life::LeavesWork => {
                        tokio::time::sleep(SERVED).await;
                        failed("stuck", false)
                    }
                    Life::Hangs => {
                        let _ = stop.wait_for(|stop| *stop).await;
                        Ended {
                            result: Ok(()),
                            clean: true,
                        }
                    }
                    Life::FailsOnceAsked | Life::ServesAndFailsOnceAsked => {
                        let _ = stop.wait_for(|stop| *stop).await;
                        failed("no database", true)
                    }
                    Life::ServesAndIsCutOff => {
                        let _ = stop.wait_for(|stop| *stop).await;
                        Ended {
                            result: Ok(()),
                            clean: false,
                        }
                    }
                    Life::Serves(slow) => {
                        let _ = stop.wait_for(|stop| *stop).await;
                        tokio::time::sleep(slow).await;
                        Ended {
                            result: Ok(()),
                            clean: true,
                        }
                    }
                }
            };
            Instance {
                served,
                ended: Box::pin(ended),
            }
        };
        let member = Member {
            name,
            stop_within: Some(DRAIN - DRAIN_MARGIN),
            start: Box::new(start),
        };
        (member, started)
    }

    const HEALTHY: Life = Life::Serves(Duration::ZERO);
    const SECOND: Duration = Duration::from_secs(1);
    /// How long a fake instance serves where only the failure matters.
    const SERVED: Duration = Duration::from_secs(10);

    async fn run_and_stop_after(members: Vec<Member>, after: Duration) -> Result<(), String> {
        supervise(members, TEST, tokio::time::sleep(after)).await
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_that_cannot_start_leaves_its_peers_alone_and_serves_once_its_cause_is_gone() {
        let errors = Errors::default();
        let _logs = errors.recorded();
        let (good, peers) = member("breg", &[HEALTHY]);
        let lives = [Life::FailsToStart, Life::FailsToStart, HEALTHY];
        let (bad, tried) = member("casework", &lives);
        let ending = run_and_stop_after(vec![good, bad], SERVED);
        tokio::pin!(ending);
        // Before the first retry.
        let soon = tokio::time::timeout(SECOND / 2, &mut ending).await;
        assert!(soon.is_err());
        let first = errors.lines();
        assert_eq!(first.len(), 1, "{first:?}");
        for part in [
            "product=\"casework\"",
            "no database",
            "failed to start and is not serving",
        ] {
            assert!(first[0].contains(part), "{first:?}");
        }
        assert_eq!(ending.await, Ok(()));
        assert_eq!(peers.load(Ordering::SeqCst), 1);
        assert_eq!(tried.load(Ordering::SeqCst), 3);
        assert_eq!(errors.lines().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_instance_that_fails_early_is_retried_like_a_later_one() {
        let (good, peers) = member("breg", &[HEALTHY]);
        let (bad, tried) = member("casework", &[Life::ServesThenFails(SECOND), HEALTHY]);
        assert_eq!(run_and_stop_after(vec![good, bad], SERVED).await, Ok(()));
        assert_eq!(peers.load(Ordering::SeqCst), 1);
        assert_eq!(tried.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_while_a_member_never_served_is_a_normal_stop() {
        for life in [Life::FailsToStart, Life::Hangs, Life::FailsOnceAsked] {
            let (good, _) = member("breg", &[HEALTHY]);
            let (bad, _) = member("casework", &[life]);
            let stopped = run_and_stop_after(vec![good, bad], SERVED).await;
            assert_eq!(stopped, Ok(()));
        }
        // What had served may have been cut short by such a failure.
        let (bad, _) = member("casework", &[Life::ServesAndFailsOnceAsked]);
        assert_eq!(
            run_and_stop_after(vec![bad], SERVED).await,
            Err("casework: no database".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_later_error_restarts_only_the_member_that_failed() {
        let (good, peers) = member("breg", &[HEALTHY]);
        let (bad, tried) = member("casework", &[Life::ServesThenFails(SERVED), HEALTHY]);
        assert_eq!(
            run_and_stop_after(vec![good, bad], Duration::from_secs(600)).await,
            Ok(())
        );
        assert_eq!(peers.load(Ordering::SeqCst), 1);
        assert_eq!(tried.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn returning_without_a_stop_request_is_a_failure_to_repair() {
        let (bad, tried) = member("casework", &[Life::ServesThenReturns(SERVED), HEALTHY]);
        assert_eq!(
            run_and_stop_after(vec![bad], Duration::from_secs(600)).await,
            Ok(())
        );
        assert_eq!(tried.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_that_keeps_failing_is_retried_until_it_recovers() {
        const FAILED_STARTS: u32 = 50;
        let errors = Errors::default();
        let _logs = errors.recorded();
        let (good, peers) = member("breg", &[HEALTHY]);
        let mut lives = vec![Life::ServesThenFails(SERVED)];
        lives.extend([Life::FailsToStart; FAILED_STARTS as usize]);
        lives.push(HEALTHY);
        let (bad, tried) = member("casework", &lives);
        let hour = Duration::from_secs(3600);
        let began = Instant::now();
        assert_eq!(run_and_stop_after(vec![good, bad], hour).await, Ok(()));
        // Neither member ended the host before the operator asked.
        assert!(began.elapsed() >= hour);
        assert_eq!(peers.load(Ordering::SeqCst), 1);
        assert_eq!(tried.load(Ordering::SeqCst), 1 + FAILED_STARTS + 1);
        // Operators raise alerts on these texts. The first failure had served.
        let lines = errors.lines();
        assert_eq!(lines.len(), FAILED_STARTS as usize);
        let (first, later) = lines.split_at(TEST.tolerated as usize - 1);
        let all = |lines: &[String], text| lines.iter().all(|line| line.contains(text));
        assert!(
            all(first, "failed to start and is not serving"),
            "{first:?}"
        );
        assert!(all(later, "keeps failing and is not serving"), "{later:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_while_a_member_keeps_failing_is_a_normal_stop() {
        let lives = [Life::ServesThenFails(SERVED), Life::FailsToStart];
        let (bad, _) = member("casework", &lives);
        assert_eq!(
            run_and_stop_after(vec![bad], Duration::from_secs(600)).await,
            Ok(())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failures_between_stable_instances_never_add_up() {
        let (bad, tried) = member("casework", &[Life::ServesThenFails(TEST.stable)]);
        // Twenty instances and their pauses, up to the middle of the last one.
        let stop = (TEST.stable + SECOND) * 20 - SECOND / 2;
        assert_eq!(run_and_stop_after(vec![bad], stop).await, Ok(()));
        assert_eq!(tried.load(Ordering::SeqCst), 20);
    }

    #[tokio::test(start_paused = true)]
    async fn an_instance_that_left_work_behind_stops_every_member_and_fails() {
        let drains = Duration::from_secs(5);
        let (good, peers) = member("breg", &[Life::Serves(drains)]);
        let (bad, tried) = member("casework", &[Life::LeavesWork, HEALTHY]);
        let began = Instant::now();
        assert_eq!(
            supervise(vec![good, bad], TEST, std::future::pending()).await,
            Err("casework: stuck; it cannot be restarted in this process".to_owned())
        );
        // The peer was given the time it needed to stop, and no more.
        assert_eq!(began.elapsed(), SERVED + drains);
        assert_eq!(peers.load(Ordering::SeqCst), 1);
        assert_eq!(tried.load(Ordering::SeqCst), 1);
    }

    /// The error events of this thread, each with its fields.
    #[derive(Clone, Default)]
    struct Errors(Arc<Mutex<Vec<String>>>);
    impl Errors {
        #[must_use]
        fn recorded(&self) -> tracing::subscriber::DefaultGuard {
            use tracing_subscriber::prelude::*;
            tracing::subscriber::set_default(tracing_subscriber::registry().with(self.clone()))
        }

        fn lines(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Errors {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::ERROR {
                let mut line = String::new();
                event.record(
                    &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                        line += &format!("{field}={value:?} ");
                    },
                );
                self.0.lock().unwrap().push(line);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_restarted_instance_that_hangs_is_reported_and_left_alone() {
        let errors = Errors::default();
        let _logs = errors.recorded();
        let (bad, tried) = member("casework", &[Life::ServesThenFails(SERVED), Life::Hangs]);
        // The instance that hangs starts after the first has served and a pause.
        let stop = SERVED + SECOND + SILENT * 3 + SECOND;
        assert_eq!(run_and_stop_after(vec![bad], stop).await, Ok(()));
        let lines = errors.lines();
        assert_eq!(lines.len(), 3);
        for line in lines {
            assert!(line.contains("started but is not serving"), "{line}");
        }
        assert_eq!(tried.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_pause_doubles_up_to_its_bound() {
        let seconds = [1, 2, 3, 4, 5, 6, 7, 8, u32::MAX]
            .map(|failures| Restarts::HOST.delay(failures).as_secs());
        assert_eq!(seconds, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_during_the_pause_does_not_wait_for_it_or_start_again() {
        let slow = Restarts {
            first_delay: Duration::from_secs(30),
            ..TEST
        };
        let (bad, tried) = member("casework", &[Life::ServesThenFails(SERVED)]);
        let began = Instant::now();
        let asked = tokio::time::sleep(SERVED + Duration::from_secs(5));
        assert_eq!(supervise(vec![bad], slow, asked).await, Ok(()));
        assert!(began.elapsed() < SERVED + Duration::from_secs(6));
        assert_eq!(tried.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_member_gets_its_whole_bound_and_no_more() {
        for (slow, expected) in [
            (DRAIN - SECOND, Ok(())),
            (
                DRAIN + SECOND,
                Err("shutdown timeout while stopping breg".to_owned()),
            ),
        ] {
            let (one, _) = member("breg", &[Life::Serves(slow)]);
            let (other, _) = member("casework", &[HEALTHY]);
            assert_eq!(run_and_stop_after(vec![one, other], SECOND).await, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_without_a_limit_finishes_its_work_however_long_it_takes() {
        let hour = Duration::from_secs(3600);
        let evidence = || {
            let (mut evidence, _) = member("evidence", &[Life::Serves(hour)]);
            evidence.stop_within = None;
            evidence
        };
        let began = Instant::now();
        let (other, _) = member("casework", &[HEALTHY]);
        let stopped = run_and_stop_after(vec![evidence(), other], SECOND).await;
        assert_eq!(stopped, Ok(()));
        assert_eq!(began.elapsed(), SECOND + hour);

        // A peer that is stuck does not cut it short, and is not waited for.
        let began = Instant::now();
        let (stuck, _) = member("casework", &[Life::Serves(hour * 2)]);
        assert_eq!(
            run_and_stop_after(vec![evidence(), stuck], SECOND).await,
            Err("shutdown timeout while stopping casework".to_owned())
        );
        assert_eq!(began.elapsed(), SECOND + hour);
    }

    #[tokio::test(start_paused = true)]
    async fn work_cut_off_by_a_requested_stop_is_a_failure() {
        let (cut, _) = member("casework", &[Life::ServesAndIsCutOff]);
        let (other, _) = member("breg", &[HEALTHY]);
        let stopped = run_and_stop_after(vec![cut, other], SECOND).await;
        let reason = stopped.unwrap_err();
        assert!(
            reason.starts_with("casework: was cut off with work still running"),
            "{reason}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_supervision_that_panicked_is_not_waited_for() {
        let (good, _) = member("breg", &[HEALTHY]);
        let broken = Member {
            name: "evidence",
            stop_within: None,
            start: Box::new(|_| -> Instance { panic!("expected") }),
        };
        // The peer that cannot stop makes the host wait past its deadline,
        // where a member without a limit would keep it for ever.
        let (stuck, _) = member("casework", &[Life::Serves(DRAIN * 2)]);
        let ending = supervise(vec![good, broken, stuck], TEST, std::future::pending());
        assert_eq!(
            tokio::time::timeout(DRAIN + SECOND, ending).await.unwrap(),
            Err("evidence: its supervision failed".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_fatal_end_is_logged_before_the_peers_have_stopped() {
        let errors = Errors::default();
        let _logs = errors.recorded();
        let (slow, _) = member("breg", &[Life::Serves(DRAIN - SECOND)]);
        let (bad, _) = member("casework", &[Life::LeavesWork]);
        let ending = supervise(vec![slow, bad], TEST, std::future::pending());
        tokio::pin!(ending);
        let failed = SERVED + SECOND;
        assert!(tokio::time::timeout(failed, &mut ending).await.is_err());
        assert_eq!(errors.lines().len(), 1);
        assert!(ending.await.is_err());
        assert_eq!(errors.lines().len(), 1);
    }
}
