// SPDX-License-Identifier: Apache-2.0
//! Keep each member serving without letting one failure stop its peers.
//!
//! Nothing here knows how an instance runs. A member says how to start one,
//! when it serves and how it ended, so an instance can be a runtime of this
//! process or a process of its own under the same rules.

use std::{collections::BTreeSet, future::Future, pin::Pin, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::Instant,
};

/// Turns true once, when the host wants every member to stop.
pub(super) type Stop = watch::Receiver<bool>;
type Pending<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub(super) struct Member {
    pub name: &'static str,
    /// The longest this member takes to end after a stop request.
    pub stop_within: Duration,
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
    /// Whether nothing the instance started is still running. Another one is
    /// never started beside the remains of the last.
    pub clean: bool,
}

/// When to try a failed member again. It is tried without end, so it recovers
/// by itself once its database or activated package is repaired.
#[derive(Clone, Copy)]
pub(super) struct Restarts {
    pub first_delay: Duration,
    pub longest_delay: Duration,
    /// Consecutive failures above this are logged as errors.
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

/// How long past the slowest member's own bound the host waits. It covers
/// shutting that member's runtime down and reporting how it ended.
const DRAIN_MARGIN: Duration = Duration::from_secs(10);

/// The longest the host takes to end after a stop request.
pub(super) fn drain_bound(members: impl Iterator<Item = Duration>) -> Duration {
    members.max().unwrap_or_default() + DRAIN_MARGIN
}

enum End {
    Stopped(Result<(), String>),
    /// A failure this process cannot repair, so every member has to stop.
    Fatal(String),
}

/// Run every member until a stop is requested on `signals` or none is left.
/// A second request ends the wait for members that are still stopping. A
/// member that never served, or that cannot be started again in this process,
/// stops its peers and is the result, so whatever runs the host starts afresh.
pub(super) async fn supervise(
    members: Vec<Member>,
    restarts: Restarts,
    mut signals: mpsc::Receiver<()>,
) -> Result<(), String> {
    let drain = drain_bound(members.iter().map(|member| member.stop_within));
    let (stop, stopping) = watch::channel(false);
    let mut running = members
        .iter()
        .map(|member| member.name)
        .collect::<BTreeSet<_>>();
    let mut tasks = JoinSet::new();
    for member in members {
        let stopping = stopping.clone();
        tasks.spawn(async move { (member.name, keep(member, stopping, restarts).await) });
    }
    let mut outcome = Ok(());
    loop {
        tokio::select! {
            ended = tasks.join_next() => match ended {
                Some(Ok((name, End::Fatal(reason) | End::Stopped(Err(reason))))) => {
                    running.remove(name);
                    outcome = outcome.and(Err(format!("{name}: {reason}")));
                    break;
                }
                Some(Ok((name, End::Stopped(Ok(()))))) => {
                    running.remove(name);
                }
                Some(Err(_)) => {
                    outcome = outcome.and(Err("a member's supervision failed".to_owned()));
                    break;
                }
                None => return outcome,
            },
            Some(()) = signals.recv() => break,
        }
    }
    tracing::info!(members = ?running, "stopping");
    stop.send_replace(true);
    let deadline = tokio::time::sleep(drain);
    tokio::pin!(deadline);
    loop {
        let interrupted = tokio::select! {
            ended = tasks.join_next() => match ended {
                Some(Ok((name, End::Stopped(result)))) => {
                    running.remove(name);
                    if let Err(reason) = result {
                        tracing::error!(product = name, %reason, "failed while stopping");
                        outcome = outcome.and(Err(format!("{name}: {reason}")));
                    }
                    continue;
                }
                Some(Ok((name, End::Fatal(reason)))) => {
                    running.remove(name);
                    outcome = outcome.and(Err(format!("{name}: {reason}")));
                    continue;
                }
                Some(Err(_)) => {
                    outcome = outcome.and(Err("a member's supervision failed".to_owned()));
                    continue;
                }
                None => return outcome,
            },
            Some(()) = signals.recv() => "second stop request",
            () = &mut deadline => "shutdown timeout",
        };
        let left = running.into_iter().collect::<Vec<_>>().join(", ");
        return outcome.and(Err(format!("{interrupted} while stopping {left}")));
    }
}

/// Run one member, starting it again whenever it ends without being asked.
async fn keep(mut member: Member, stop: Stop, restarts: Restarts) -> End {
    let product = member.name;
    let (mut ever_served, mut failures, mut restarted) = (false, 0u32, 0u64);
    loop {
        let Instance {
            mut served,
            mut ended,
        } = (member.start)(stop.clone());
        let mut serving_since = None;
        let ended = loop {
            tokio::select! {
                biased;
                ended = &mut ended => break ended,
                () = &mut served, if serving_since.is_none() => {
                    serving_since = Some(Instant::now());
                    ever_served = true;
                    tracing::info!(product, restarts = restarted, "serving");
                }
            }
        };
        if *stop.borrow() {
            return End::Stopped(ended.result);
        }
        let reason = match ended.result {
            Ok(()) => "stopped without being asked to".to_owned(),
            Err(reason) => reason,
        };
        if !ever_served {
            return End::Fatal(reason);
        }
        if !ended.clean {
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
        if failures > restarts.tolerated {
            tracing::error!(
                product,
                %reason,
                consecutive_failures = failures,
                restarts = restarted,
                retry_in_ms,
                "keeps failing and is not serving; restarting it, its peers keep serving"
            );
        } else {
            tracing::warn!(
                product,
                %reason,
                consecutive_failures = failures,
                restarts = restarted,
                retry_in_ms,
                "failed; restarting it, its peers keep serving"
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
            Arc,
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
        /// Serves until asked to stop, then takes this long.
        Serves(Duration),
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
                Life::FailsToStart => Box::pin(std::future::pending()),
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
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        failed("stuck", false)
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
            stop_within: DRAIN - DRAIN_MARGIN,
            start: Box::new(start),
        };
        (member, started)
    }

    const HEALTHY: Life = Life::Serves(Duration::ZERO);
    const SECOND: Duration = Duration::from_secs(1);

    async fn run_and_stop_after(members: Vec<Member>, after: Duration) -> Result<(), String> {
        let (ask, signals) = mpsc::channel(1);
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let _ = ask.send(()).await;
            std::future::pending::<()>().await;
        });
        supervise(members, TEST, signals).await
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_that_never_served_fails_the_whole_start_with_its_cause() {
        let (good, started) = member("breg", &[HEALTHY]);
        let (bad, tried) = member("casework", &[Life::FailsToStart]);
        let (_ask, signals) = mpsc::channel(1);
        let began = Instant::now();
        assert_eq!(
            supervise(vec![good, bad], TEST, signals).await,
            Err("casework: no database".to_owned())
        );
        // The peer was asked to stop instead of running into the drain bound.
        assert!(began.elapsed() < DRAIN);
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(tried.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_later_error_restarts_only_the_member_that_failed() {
        let (good, peers) = member("breg", &[HEALTHY]);
        let (bad, tried) = member("casework", &[Life::ServesThenFails(SECOND), HEALTHY]);
        assert_eq!(
            run_and_stop_after(vec![good, bad], Duration::from_secs(600)).await,
            Ok(())
        );
        assert_eq!(peers.load(Ordering::SeqCst), 1);
        assert_eq!(tried.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn returning_without_a_stop_request_is_a_failure_to_repair() {
        let (bad, tried) = member("casework", &[Life::ServesThenReturns(SECOND), HEALTHY]);
        assert_eq!(
            run_and_stop_after(vec![bad], Duration::from_secs(600)).await,
            Ok(())
        );
        assert_eq!(tried.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_that_keeps_failing_is_retried_until_it_recovers() {
        const FAILED_STARTS: u32 = 50;
        let (good, peers) = member("breg", &[HEALTHY]);
        let mut lives = vec![Life::ServesThenFails(SECOND)];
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
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_while_a_member_keeps_failing_is_a_normal_stop() {
        let lives = [Life::ServesThenFails(SECOND), Life::FailsToStart];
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
        let (_ask, signals) = mpsc::channel(1);
        let began = Instant::now();
        assert_eq!(
            supervise(vec![good, bad], TEST, signals).await,
            Err("casework: stuck; it cannot be restarted in this process".to_owned())
        );
        // The peer was given the time it needed to stop, and no more.
        assert_eq!(began.elapsed(), SECOND + drains);
        assert_eq!(peers.load(Ordering::SeqCst), 1);
        assert_eq!(tried.load(Ordering::SeqCst), 1);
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
        let (bad, tried) = member("casework", &[Life::ServesThenFails(SECOND)]);
        let (ask, signals) = mpsc::channel(1);
        let began = Instant::now();
        let ((), result) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                ask.send(()).await.unwrap();
            },
            supervise(vec![bad], slow, signals)
        );
        assert_eq!(result, Ok(()));
        assert!(began.elapsed() < Duration::from_secs(6));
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
    async fn a_second_stop_request_ends_the_drain() {
        let (one, _) = member("breg", &[Life::Serves(DRAIN - SECOND)]);
        let (ask, signals) = mpsc::channel(1);
        let began = Instant::now();
        let ((), result) = tokio::join!(
            async {
                ask.send(()).await.unwrap();
                tokio::time::sleep(SECOND).await;
                ask.send(()).await.unwrap();
            },
            supervise(vec![one], TEST, signals)
        );
        assert_eq!(
            result,
            Err("second stop request while stopping breg".to_owned())
        );
        assert!(began.elapsed() < Duration::from_secs(2));
    }
}
