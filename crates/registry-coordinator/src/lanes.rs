// SPDX-License-Identifier: Apache-2.0
//! The lanes of the durable worker: several steps are sent at the same time,
//! while one loop claims them.
//!
//! One service that hangs must not hold the work of the others. So a connection
//! has a number of steps that may call it at once, the outside services share a
//! smaller number together, and one lane stays for the steps that call nobody.
//! The claim leaves out a connection that has no room, and takes the oldest
//! other step.
//!
//! A service that is down does not get all of its due steps, but one try at a
//! time: see [`crate::brake`].

use crate::{
    brake::{Brake, Change, Heard, Tries, PAUSES},
    metrics::{Metrics, StepAttempt},
    runtime::{ConnectionConfig, RuntimeConfig, DEFAULT_OUTSIDE_CALLS, DEFAULT_PRODUCT_CALLS},
    store::{brake_rule, Job, LaneDispatchers, Store, EVERY_CONNECTION},
    worker::Worker,
    CoordinatorError, Result,
};
use registry_platform_dispatch::postgres::{
    Claim, DispatchTransport, FinishError, LeasedJob, MaintenanceCadence,
};
use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    sync::Mutex,
    task::{Id, JoinError, JoinSet},
    time::Instant,
};

/// Lanes of a worker whose pool has room for them.
const MAXIMUM_LANES: usize = 8;
/// Sessions of the pool that the lanes leave to the listener and the sweeps.
const SESSIONS_BESIDE_LANES: usize = 2;
/// Lanes that outside services never take: two for the products, one for the
/// steps that call nobody.
const LANES_WITHOUT_OUTSIDE: usize = 3;
/// Pause between two looks for expired and lapsed steps.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(2);
/// Pause between two attempts to record an outcome.
const RECORD_AGAIN: Duration = Duration::from_secs(1);

/// How many steps may be sent at once, together and for each connection.
#[derive(Debug)]
pub(crate) struct LanePlan {
    lanes: usize,
    outside: usize,
    connections: BTreeMap<String, Share>,
    /// The pauses of a connection whose service is down.
    pauses: &'static [Duration],
}

#[derive(Debug)]
struct Share {
    maximum: usize,
    outside: bool,
}

impl LanePlan {
    pub(crate) fn new(runtime: &RuntimeConfig) -> Self {
        let share = |connection: &ConnectionConfig| {
            let outside = connection.is_outside();
            let calls = connection.written_concurrent_calls().unwrap_or(if outside {
                DEFAULT_OUTSIDE_CALLS
            } else {
                DEFAULT_PRODUCT_CALLS
            });
            Share {
                maximum: calls as usize,
                outside,
            }
        };
        Self::with(
            runtime.database.effective_maximum_connections(),
            runtime
                .connections
                .iter()
                .map(|(name, connection)| (name.clone(), share(connection)))
                .collect(),
        )
    }

    fn with(pool: usize, connections: BTreeMap<String, Share>) -> Self {
        let lanes = pool
            .saturating_sub(SESSIONS_BESIDE_LANES)
            .clamp(2, MAXIMUM_LANES);
        Self {
            lanes,
            outside: lanes.saturating_sub(LANES_WITHOUT_OUTSIDE).max(1),
            connections,
            pauses: PAUSES,
        }
    }

    /// How many steps can call this connection at once, whatever its setting is.
    fn room(&self, connection: &ConnectionConfig) -> usize {
        if connection.is_outside() {
            self.outside
        } else {
            self.lanes - 1
        }
    }

    /// The connections that the next claim leaves out while `busy` names the
    /// connection of each step being sent, or `None` while no lane is free.
    fn full<'a>(&self, busy: impl Iterator<Item = &'a str>) -> Option<Vec<String>> {
        let mut lanes = 0;
        let mut calls: BTreeMap<&str, usize> = BTreeMap::new();
        for connection in busy {
            lanes += 1;
            if !connection.is_empty() {
                *calls.entry(connection).or_default() += 1;
            }
        }
        if lanes >= self.lanes {
            return None;
        }
        if calls.values().sum::<usize>() + 1 >= self.lanes {
            return Some(vec![EVERY_CONNECTION.to_owned()]);
        }
        let share = |name: &str| self.connections.get(name);
        let outside: usize = calls
            .iter()
            .filter(|(name, _)| share(name).is_some_and(|share| share.outside))
            .map(|(_, count)| count)
            .sum();
        // A step may name a connection that this runtime does not configure.
        // It gets one lane.
        let mut full: Vec<String> = calls
            .iter()
            .filter(|(name, count)| **count >= share(name).map_or(1, |share| share.maximum))
            .map(|(name, _)| (*name).to_owned())
            .collect();
        if outside >= self.outside {
            for (name, share) in &self.connections {
                if share.outside && !full.contains(name) {
                    full.push(name.clone());
                }
            }
        }
        Some(full)
    }
}

/// The limits in use for one connection, and whether its steps are held back,
/// as `doctor` reports them.
#[derive(Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConnectionLimits {
    maximum_concurrent_calls: usize,
    paused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt_timeout_milliseconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum_response_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    automatic_repeat_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_recognized_hours: Option<u32>,
}

pub(crate) fn limits<'a>(
    runtime: &'a RuntimeConfig,
    metrics: &Metrics,
) -> BTreeMap<&'a str, ConnectionLimits> {
    let plan = LanePlan::new(runtime);
    runtime
        .connections
        .iter()
        .map(|(name, connection)| {
            let (time, bytes) = connection.call_limits().unzip();
            let limits = ConnectionLimits {
                maximum_concurrent_calls: plan.connections[name].maximum.min(plan.room(connection)),
                paused: metrics.connection_paused(name),
                attempt_timeout_milliseconds: time,
                maximum_response_bytes: bytes,
                automatic_repeat_seconds: matches!(
                    connection,
                    ConnectionConfig::Breg(_) | ConnectionConfig::CaseworkReviewProducer(_)
                )
                .then_some(crate::protocol::PRODUCT_REPEAT_HOURS * 3600),
                key_recognized_hours: connection.key_recognized_hours(),
            };
            (name.as_str(), limits)
        })
        .collect()
}

/// What an operator should know about the lanes of this runtime file: the
/// JSON pointer, what is wrong, and the repair.
pub(crate) fn warnings(runtime: &RuntimeConfig) -> Vec<(String, String, String)> {
    let pool = runtime.database.effective_maximum_connections();
    let plan = LanePlan::new(runtime);
    let mut found = Vec::new();
    if plan.lanes < MAXIMUM_LANES {
        let enough = MAXIMUM_LANES + SESSIONS_BESIDE_LANES;
        let risk = if plan.lanes < LANES_WITHOUT_OUTSIDE {
            "One outside service that hangs can then hold up every step that calls a product."
        } else {
            "A service that hangs then holds a larger part of the work."
        };
        found.push((
            "/database/pool/maximumConnections".to_owned(),
            format!(
                "with {pool} database connections the worker sends at most {} steps at the same time, not {MAXIMUM_LANES}",
                plan.lanes
            ),
            format!("Allow at least {enough} connections. {risk}"),
        ));
    }
    for (name, connection) in &runtime.connections {
        let allowed = plan.room(connection);
        if let Some(written) = connection.written_concurrent_calls() {
            if written as usize > allowed {
                found.push((
                    format!("/connections/{name}/maximumConcurrentCalls"),
                    format!(
                        "at most {allowed} steps can call this connection at the same time with {pool} database connections, so {written} has no further effect"
                    ),
                    format!("Write {allowed} or less, or allow more database connections."),
                ));
            }
        }
    }
    found
}

/// What one lane came to, when it did not record its attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LaneFailure {
    /// The attempt ended with an error, and nothing was recorded for it.
    Attempt,
    Record(FinishError),
}

impl LaneFailure {
    fn as_str(self) -> &'static str {
        match self {
            Self::Attempt => "attempt-unavailable",
            Self::Record(FinishError::Unavailable) => "store-unavailable",
            Self::Record(FinishError::FenceLost) => "lease-lost",
            Self::Record(FinishError::Refused) => "outcome-refused",
            Self::Record(FinishError::Unaudited) => "audit-unavailable",
        }
    }
}

/// The step in one lane.
struct Lane {
    connection: String,
    /// The pauses that it is the one try of.
    tries: Tries,
    heard: Arc<OnceLock<Heard>>,
}

/// The steps being sent, and what the last ones learned about their services.
struct Busy {
    tasks: JoinSet<std::result::Result<(), LaneFailure>>,
    lanes: BTreeMap<Id, Lane>,
    brake: Brake,
}

pub(crate) struct Lanes {
    worker: Arc<Worker>,
    store: Arc<Store>,
    dispatchers: Arc<LaneDispatchers>,
    maintenance: MaintenanceCadence,
    plan: LanePlan,
    busy: Mutex<Busy>,
}

impl Lanes {
    pub(crate) fn new(worker: Worker, store: Arc<Store>, plan: LanePlan) -> Result<Self> {
        for connection in plan.connections.keys() {
            store.metrics().set_connection_paused(connection, false);
        }
        let busy = Busy {
            tasks: JoinSet::new(),
            lanes: BTreeMap::new(),
            brake: Brake::new(plan.connections.keys(), plan.pauses),
        };
        Ok(Self {
            dispatchers: Arc::new(store.lane_dispatchers()?),
            worker: Arc::new(worker),
            store,
            maintenance: MaintenanceCadence::new(MAINTENANCE_INTERVAL),
            plan,
            busy: Mutex::new(busy),
        })
    }

    /// Send the oldest due step that has room in a lane of its own. The answer
    /// is false when nothing is due and nothing is being sent. While no lane is
    /// free, or nothing is due beside the steps being sent, this waits for a
    /// lane to end, for `pause`, or for `stop`.
    ///
    /// # Errors
    ///
    /// The claim failed, or, with the code [`LANE_FAILED`], a lane ended without
    /// recording its attempt. All lanes that ended by now are reported as one
    /// error.
    pub(crate) async fn tick(
        &self,
        pause: Duration,
        stop: impl Future<Output = ()>,
    ) -> Result<bool> {
        let mut busy = self.busy.lock().await;
        let mut healthy = true;
        while let Some(ended) = busy.tasks.try_join_next_with_id() {
            healthy &= self.ended(&mut busy, ended);
        }
        if !healthy {
            return Err(lane_failed());
        }
        if let Some(mut left_out) = self
            .plan
            .full(busy.lanes.values().map(|lane| lane.connection.as_str()))
        {
            left_out.extend(busy.brake.rules(Instant::now()).map(brake_rule));
            match self
                .dispatchers
                .claim(self.maintenance.next_claim(), left_out)
                .await
                .map_err(|_| unavailable())?
            {
                Claim::Leased(job) => {
                    let connection = job.job.connection().to_owned();
                    let lane = Lane {
                        tries: job
                            .job
                            .pausable
                            .map(|asks| busy.brake.claimed(&connection, asks))
                            .unwrap_or_default(),
                        heard: job.job.heard.clone(),
                        connection,
                    };
                    let task = busy
                        .tasks
                        .spawn(send(self.worker.clone(), self.dispatchers.clone(), job))
                        .id();
                    busy.lanes.insert(task, lane);
                    return Ok(true);
                }
                Claim::Expired => return Ok(true),
                Claim::Idle if busy.tasks.is_empty() => return Ok(false),
                Claim::Idle => {}
            }
        }
        let ended = tokio::select! {
            ended = busy.tasks.join_next_with_id() => ended,
            () = tokio::time::sleep(pause) => None,
            () = stop => None,
        };
        if ended.is_none_or(|ended| self.ended(&mut busy, ended)) {
            Ok(true)
        } else {
            Err(lane_failed())
        }
    }

    /// Wait until every lane has recorded its attempt or has given up. Nothing
    /// is claimed meanwhile.
    pub(crate) async fn drain(&self) {
        let mut busy = self.busy.lock().await;
        while let Some(ended) = busy.tasks.join_next_with_id().await {
            self.ended(&mut busy, ended);
        }
    }

    /// Tell the brake what the step learned about its service.
    fn heard(&self, brake: &mut Brake, lane: &Lane) {
        let connection = lane.connection.as_str();
        let heard = lane.heard.get().copied();
        let Some(change) = brake.ended(connection, lane.tries, heard, Instant::now()) else {
            return;
        };
        let paused = change == Change::Paused;
        self.store
            .metrics()
            .set_connection_paused(connection, paused);
        if paused {
            tracing::warn!(
                connection,
                "a service failed three times in a row, or gave answers that cannot be used; one step at a time tries it, and the others wait without using an attempt"
            );
        } else {
            tracing::info!(connection, "a service answers again; its steps go on");
        }
    }

    /// Free the lane, and answer whether the store and the attempt were in
    /// order. A lane that crashed is counted and logged, and its lease lapses:
    /// it says nothing about the other lanes.
    fn ended(
        &self,
        busy: &mut Busy,
        ended: std::result::Result<(Id, std::result::Result<(), LaneFailure>), JoinError>,
    ) -> bool {
        let (lane, failure) = match ended {
            Ok((lane, recorded)) => (lane, recorded.err()),
            Err(error) => {
                self.store
                    .metrics()
                    .record_step_attempt(StepAttempt::Crashed);
                // The panic may hold values of a case, so only the fact is told.
                tracing::error!(
                    "a lane of the worker crashed; its step is taken again after its lease ends"
                );
                (error.id(), None)
            }
        };
        if let Some(lane) = busy.lanes.remove(&lane) {
            self.heard(&mut busy.brake, &lane);
        }
        let Some(failure) = failure else { return true };
        tracing::warn!(
            reason = failure.as_str(),
            "a lane of the worker ended without the full record of its attempt"
        );
        // Another worker, or the end of the lease, decided this step already.
        failure == LaneFailure::Record(FinishError::FenceLost)
    }
}

/// Send one leased step and record what it did. While the database does not
/// answer, the lane keeps the outcome and records it again each second. The
/// lease, not the clock, ends this: once another worker has recovered the step,
/// the fence refuses the outcome.
async fn send(
    worker: Arc<Worker>,
    dispatchers: Arc<LaneDispatchers>,
    job: LeasedJob<Job>,
) -> std::result::Result<(), LaneFailure> {
    let sent = worker.send(&job).await.map_err(|_| LaneFailure::Attempt)?;
    record(|| dispatchers.finish(&job, sent.clone())).await
}

async fn record<F, T>(mut finish: impl FnMut() -> F) -> std::result::Result<(), LaneFailure>
where
    F: Future<Output = std::result::Result<T, FinishError>>,
{
    let mut told = false;
    loop {
        match finish().await {
            Ok(_) => return Ok(()),
            Err(FinishError::Unavailable) => {
                if !std::mem::replace(&mut told, true) {
                    tracing::warn!(
                        "the outcome of an attempt could not be recorded; recording it again until its lease is recovered"
                    );
                }
                tokio::time::sleep(RECORD_AGAIN).await;
            }
            Err(error) => return Err(LaneFailure::Record(error)),
        }
    }
}

/// A lane ended without recording its attempt. The claim itself worked, so this
/// asks for a check of the deployment and says nothing about the next claim.
pub(crate) const LANE_FAILED: &str = "lane-unrecorded";

fn lane_failed() -> CoordinatorError {
    CoordinatorError::new(
        LANE_FAILED,
        "an attempt ended without the full record of its outcome",
    )
}

fn unavailable() -> CoordinatorError {
    CoordinatorError::new(
        "worker-unavailable",
        "the durable worker could not complete a step",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Two products and three outside services with the default numbers.
    fn plan(pool: usize) -> LanePlan {
        let share = |maximum, outside| Share { maximum, outside };
        LanePlan::with(
            pool,
            [
                ("casework", share(4, false)),
                ("register", share(4, false)),
                ("tax", share(2, true)),
                ("land", share(2, true)),
                ("office", share(2, true)),
            ]
            .map(|(name, share)| (name.to_owned(), share))
            .into(),
        )
    }

    fn full(plan: &LanePlan, busy: &[&str]) -> Option<Vec<String>> {
        plan.full(busy.iter().copied())
    }

    #[test]
    fn the_lanes_follow_the_pool() {
        for (pool, lanes, outside) in [
            (2, 2, 1),
            (4, 2, 1),
            (5, 3, 1),
            (6, 4, 1),
            (7, 5, 2),
            (9, 7, 4),
            (10, 8, 5),
            (64, 8, 5),
        ] {
            let plan = plan(pool);
            assert_eq!((plan.lanes, plan.outside), (lanes, outside), "pool {pool}");
        }
    }

    #[test]
    fn a_connection_without_room_is_left_out() {
        let plan = plan(10);
        assert_eq!(full(&plan, &[]).unwrap(), Vec::<String>::new());
        assert_eq!(full(&plan, &["tax"]).unwrap(), Vec::<String>::new());
        assert_eq!(full(&plan, &["tax", "tax"]).unwrap(), ["tax"]);
        assert_eq!(full(&plan, &["casework"; 4]).unwrap(), ["casework"]);
        // The name of a connection that this runtime does not know, and the
        // mark of a step without a recorded one, get one lane.
        assert_eq!(full(&plan, &["gone", "?"]).unwrap(), ["?", "gone"]);
    }

    #[test]
    fn outside_services_together_leave_lanes_for_the_products() {
        let mut left_out = full(&plan(10), &["tax", "tax", "land", "land", "office"]).unwrap();
        left_out.sort_unstable();
        assert_eq!(left_out, ["land", "office", "tax"]);
        // A pool of five has three lanes: one outside call, one product, and
        // one for the steps that call nobody.
        let mut left_out = full(&plan(5), &["tax"]).unwrap();
        left_out.sort_unstable();
        assert_eq!(left_out, ["land", "office", "tax"]);
    }

    #[test]
    fn calls_never_take_the_last_lane() {
        let plan = plan(10);
        let calls = [
            "casework", "casework", "casework", "casework", "register", "register", "register",
        ];
        assert_eq!(full(&plan, &calls).unwrap(), [EVERY_CONNECTION]);
        // A step that calls nobody does not count as a call.
        assert_eq!(
            full(&plan, &[&calls[..6], &[""]].concat()).unwrap(),
            ["casework"]
        );
        assert_eq!(full(&plan, &[&calls[..], &[""]].concat()), None);
        assert_eq!(full(&plan, &[""; 8]), None);
        assert_eq!(
            full(&self::plan(2), &["casework"]).unwrap(),
            [EVERY_CONNECTION]
        );
    }

    #[test]
    fn doctor_shows_the_limits_in_use() {
        let example = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/external-directory/runtime.yaml");
        let mut runtime = RuntimeConfig::load(&example.canonicalize().unwrap()).unwrap();
        let laboratory = serde_json::from_value(serde_json::json!({
            "type":"external-http", "baseUrl":"http://127.0.0.1:9", "paths":["status"],
            "commandPath":"orders", "responseSchema":{"type":"object"},
            "repeatedCommand":{
                "acknowledgement":"service-acts-once-per-key-also-while-running",
                "keyRecognizedHours":24
            }
        }))
        .unwrap();
        runtime.connections.insert("laboratory".into(), laboratory);
        let metrics = Metrics::default();
        metrics.set_connection_paused("directory", true);
        assert_eq!(
            serde_json::to_value(limits(&runtime, &metrics)).unwrap(),
            serde_json::json!({"directory":{
                "maximumConcurrentCalls":2,
                "paused":true,
                "attemptTimeoutMilliseconds":10_000,
                "maximumResponseBytes":65_536,
            }, "laboratory":{
                "maximumConcurrentCalls":2,
                "paused":false,
                "attemptTimeoutMilliseconds":10_000,
                "maximumResponseBytes":65_536,
                "keyRecognizedHours":24,
            }})
        );
    }

    /// Answers with each outcome in turn, then with the last one again.
    async fn recorded(
        answers: &[std::result::Result<(), FinishError>],
    ) -> (std::result::Result<(), LaneFailure>, usize) {
        let asked = AtomicUsize::new(0);
        let result = record(|| {
            let turn = asked.fetch_add(1, Ordering::SeqCst);
            std::future::ready(answers[turn.min(answers.len() - 1)])
        })
        .await;
        (result, asked.load(Ordering::SeqCst))
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_database_that_does_not_answer_is_asked_again() {
        let away = Err(FinishError::Unavailable);
        let begun = tokio::time::Instant::now();
        assert_eq!(recorded(&[away, away, Ok(())]).await, (Ok(()), 3));
        assert_eq!(begun.elapsed(), 2 * RECORD_AGAIN);
        // The fence ends it, however long the database was away.
        assert_eq!(
            recorded(&[away, away, away, Err(FinishError::FenceLost)]).await,
            (Err(LaneFailure::Record(FinishError::FenceLost)), 4)
        );
        for error in [
            FinishError::FenceLost,
            FinishError::Refused,
            FinishError::Unaudited,
        ] {
            assert_eq!(
                recorded(&[Err(error), Ok(())]).await,
                (Err(LaneFailure::Record(error)), 1),
                "{error}"
            );
        }
    }
}

#[cfg(all(test, feature = "postgres-test"))]
#[path = "../tests/support/lanes_postgres.rs"]
mod postgres_tests;
