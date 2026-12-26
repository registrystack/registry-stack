// SPDX-License-Identifier: Apache-2.0
//! Operational counters, served only on the operator-private metrics
//! listener.
//!
//! `/metrics` is a route on a separate socket that `deployment.metricsListener`
//! names, never on the public listener, so the public contract is unchanged
//! and reaching the counters requires reaching a different, private address.
//! Without `metricsListener` nothing is served.
//!
//! Every label but one is closed by construction: each one is an enum here, and
//! every value is exposed from zero. Run identifiers, idempotency keys, inputs,
//! step outputs, principals, clients, flow ids, step names, authored outcomes
//! and problem details never become labels, so no caller can write text into a
//! series.
//!
//! The one exception is the name of a connection. The operator needs to see
//! which service holds up its cases, and only the name says it. The set is the
//! connections of the runtime file, at most sixteen, fixed for the life of the
//! process and exposed from zero. A step that names any other connection adds
//! no series.
//!
//! The flow id is not a label either, although an operator declares it and a
//! deployment serves at most sixteen. A per-flow series would need the run's
//! flow at every count, which an attempt whose snapshot does not decode does
//! not have, and it would make the series set depend on the deployment rather
//! than on this file. The audit journal and `coordinatorctl` already answer
//! per-flow questions.
//!
//! A run is counted as admitted when its admission commits; a replayed start
//! key returns the original run and is not counted again. A run is counted as
//! finished each time a committed transaction moves it into a terminal state,
//! by that state, so a failed run an operator later retries or cancels counts
//! again when it ends again. Step attempts are counted by what the worker's
//! attempt came to, local steps (wait, choose, finish) included.
//!
//! Authentication refusals are counted here rather than written to the audit
//! journal: a refused credential names no principal to hold accountable, and
//! journaling it would let an unauthenticated caller grow the journal.
//!
//! The dispatch queue is a gauge sampled from the store when the metrics are
//! scraped, counting only the states work waits in: `pending`, `leased`, and
//! `unknown`. When the store cannot be read the gauge has no samples for that
//! scrape, so the series goes stale rather than reporting an empty queue.
//!
//! Every database read of one scrape shares one five-second deadline, and each
//! read's server-side statement timeout is the time left, so a slow query is
//! cancelled on the server. A failed read is logged by its error class (timeout,
//! pool, or the SQLSTATE) and counted once in
//! `coordinator_metrics_sample_failures_total`.
//!
//! Held and stuck work is sampled the same way, in one read-only statement
//! per scrape that counts every row, so a gauge is never capped the way the
//! doctor report's run list is: runs in `attention` (split into those held
//! because this version does not restore their retained definition and all
//! others), runs that wait for restore review, whether the restore and
//! admission holds are set, the age of the oldest due pending job, and the
//! review withdrawals still repeated without a confirmation. A failed sample
//! leaves all of them without samples for that scrape.
//!
//! `coordinator_sending_held` is not sampled. It says how this process was
//! started, while `coordinator_hold_active` says what the database holds.
//!
//! Every counter is per process and starts from zero at each start; work done
//! by `coordinatorctl` is a separate process and is recorded in the journal,
//! not here.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Instant;

use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use registry_platform_authcommon::RefusalRecorder;
use registry_platform_metrics::{
    CounterVec, Exposition, LabelSpace, MetricKind, ScrapeDeadline,
    CONTENT_TYPE as METRICS_CONTENT_TYPE,
};

use crate::store::Store;

/// The only route the metrics listener serves.
pub const METRICS_PATH: &str = "/metrics";

const DECLARATION: &str = "the metric declarations are valid";

/// Every counter label is an enum declared below, so each counter family is
/// closed over that enum's values and fixed by this file.
pub struct Metrics {
    admitted: CounterVec,
    finished: CounterVec,
    attempts: CounterVec,
    automatic_repeats: CounterVec,
    refusals: CounterVec,
    sample_failures: CounterVec,
    refusals_by_check: Arc<RefusalRecorder>,
    /// Whether this process holds back the steps of each configured connection.
    paused: Mutex<BTreeMap<String, bool>>,
    /// Whether this process was started without sending.
    sending_held: AtomicBool,
    /// Replies that lacked a declared field, of each connection that keeps only
    /// declared fields.
    incomplete: Mutex<BTreeMap<String, u64>>,
}

impl fmt::Debug for Metrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Metrics").finish_non_exhaustive()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            admitted: CounterVec::new(
                "coordinator_runs_admitted_total",
                "Runs whose admission committed.",
                LabelSpace::closed_zero_filled(&[], &[&[]]).expect(DECLARATION),
            )
            .expect(DECLARATION),
            finished: closed_counter(
                "coordinator_runs_finished_total",
                "Committed moves of a run into a terminal state, by that state.",
                "state",
                RunOutcome::ALL.map(RunOutcome::as_str),
            ),
            attempts: closed_counter(
                "coordinator_step_attempts_total",
                "Step attempts the worker made, by what each came to.",
                "outcome",
                StepAttempt::ALL.map(StepAttempt::as_str),
            ),
            automatic_repeats: closed_counter(
                "coordinator_automatic_repeats_total",
                "Automatic repeats of commands in doubt marked for sending, by product.",
                "product",
                ["breg", "casework"],
            ),
            refusals: closed_counter(
                "coordinator_authentication_refusals_total",
                "Bearer credentials refused before a caller was resolved.",
                "reason",
                AuthenticationRefusal::ALL.map(AuthenticationRefusal::as_str),
            ),
            sample_failures: closed_counter(
                "coordinator_metrics_sample_failures_total",
                "Scrape-time database reads that failed, by which read. A failed read leaves its gauges without samples.",
                "sample",
                SampleKind::ALL.map(SampleKind::as_str),
            ),
            refusals_by_check: Arc::new(RefusalRecorder::new("coordinator").expect(DECLARATION)),
            paused: Mutex::default(),
            sending_held: AtomicBool::default(),
            incomplete: Mutex::default(),
        }
    }
}

/// The terminal state a run reached, the closed label of
/// `coordinator_runs_finished_total`. The values are the run states the
/// status API reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunOutcome {
    Finished,
    Failed,
    Cancelled,
    CancelledAfterEffect,
    Expired,
}

impl RunOutcome {
    /// Every terminal state, in the order the exposition lists them.
    pub const ALL: [Self; 5] = [
        Self::Finished,
        Self::Failed,
        Self::Cancelled,
        Self::CancelledAfterEffect,
        Self::Expired,
    ];

    /// The state's label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Finished => "finished",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::CancelledAfterEffect => "cancelled-after-effect",
            Self::Expired => "expired",
        }
    }

    /// The terminal state a stored run state names, or `None` for a state
    /// work can still leave (`running`, `attention`, `cancel-requested`).
    #[must_use]
    pub fn from_state(state: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.as_str() == state)
    }
}

/// What one step attempt came to, the closed label of
/// `coordinator_step_attempts_total`: the send outcome the worker handed
/// Dispatch, or `unavailable` when the attempt could not reach the store. A
/// review read that failed and left its wait open is `transient`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StepAttempt {
    Accepted,
    Transient,
    Permanent,
    MaybeSent,
    Unavailable,
    /// The attempt panicked. Its step is taken again after its lease ends.
    Crashed,
}

impl StepAttempt {
    /// Every outcome, in the order the exposition lists them.
    pub const ALL: [Self; 6] = [
        Self::Accepted,
        Self::Transient,
        Self::Permanent,
        Self::MaybeSent,
        Self::Unavailable,
        Self::Crashed,
    ];

    /// The outcome's label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Transient => "transient",
            Self::Permanent => "permanent",
            Self::MaybeSent => "maybe-sent",
            Self::Unavailable => "unavailable",
            Self::Crashed => "crashed",
        }
    }
}

/// Why a bearer credential was refused before a caller was resolved, the
/// closed label of `coordinator_authentication_refusals_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticationRefusal {
    /// The credential was missing, malformed, or did not verify.
    Refused,
    /// The credential verified, but no access policy admits its client and
    /// scopes.
    Policy,
    /// The configured verifier could not answer.
    Unavailable,
}

impl AuthenticationRefusal {
    /// Every reason, in the order the exposition lists them.
    pub const ALL: [Self; 3] = [Self::Refused, Self::Policy, Self::Unavailable];

    /// The reason's label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Policy => "policy",
            Self::Unavailable => "unavailable",
        }
    }

    /// The reason an authentication problem code names. Every code other
    /// than a refused policy or an unanswering verifier refused the
    /// credential itself.
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        match code {
            "access.denied" => Self::Policy,
            "access.unavailable" => Self::Unavailable,
            _ => Self::Refused,
        }
    }
}

/// The scrape-time database reads, the closed label of
/// `coordinator_metrics_sample_failures_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleKind {
    /// The dispatch queue gauge.
    DispatchQueue,
    /// The held and stuck work gauges.
    RunHolds,
    /// The gauges of each connection.
    Connections,
}

impl SampleKind {
    /// Every read, in the order the exposition lists them.
    pub const ALL: [Self; 3] = [Self::DispatchQueue, Self::RunHolds, Self::Connections];

    /// The read's label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DispatchQueue => "dispatch-queue",
            Self::RunHolds => "run-holds",
            Self::Connections => "connections",
        }
    }
}

/// The dispatch jobs waiting in each state work waits in.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DispatchDepth {
    pub pending: i64,
    pub leased: i64,
    pub unknown: i64,
}

/// The work of one configured connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionLoad {
    pub connection: String,
    /// Seconds since its oldest pending step was due, or zero when none is.
    pub oldest_due_age_seconds: i64,
    /// Its steps being sent now, each in a lane of the worker.
    pub running_steps: i64,
}

/// Held and stuck work, counted in full from the store.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RunHolds {
    /// Runs in `attention` that are not held for a refused definition.
    pub attention_other: i64,
    /// Runs in `attention` because this version does not restore their
    /// retained definition.
    pub attention_definition_refused: i64,
    /// Runs flagged for restore review.
    pub restore_review_required: i64,
    pub restore_hold: bool,
    pub admissions_hold: bool,
    /// Seconds since the oldest pending job was due, or zero when none is.
    pub oldest_due_age_seconds: i64,
    /// Withdrawals of a review request that are still sent again after the
    /// attempts any other call gets.
    pub withdrawals_unconfirmed: i64,
}

impl Metrics {
    /// Count one committed admission.
    pub fn record_run_admitted(&self) {
        count(&self.admitted, &[]);
    }

    /// Count one committed move of a run into a terminal state.
    pub fn record_run_finished(&self, outcome: RunOutcome) {
        count(&self.finished, &[outcome.as_str()]);
    }

    /// Count one step attempt by its outcome.
    pub fn record_step_attempt(&self, attempt: StepAttempt) {
        count(&self.attempts, &[attempt.as_str()]);
    }

    pub(crate) fn record_automatic_repeat(&self, product: &str) {
        count(&self.automatic_repeats, &[product]);
    }

    /// Count one authentication refusal by its reason.
    pub fn record_authentication_refusal(&self, refusal: AuthenticationRefusal) {
        count(&self.refusals, &[refusal.as_str()]);
    }

    /// Counts every refused request by the check that failed, and admits a
    /// bounded number of log lines per check.
    #[must_use]
    pub fn refusal_recorder(&self) -> &Arc<RefusalRecorder> {
        &self.refusals_by_check
    }

    /// Say that this process was started without sending.
    pub(crate) fn set_sending_held(&self) {
        self.sending_held.store(true, Ordering::Relaxed);
    }

    /// Count one reply of which only declared fields stay, and whether one of
    /// them was missing. A connection is exposed from its first such reply.
    pub(crate) fn record_kept_reply(&self, connection: &str, incomplete: bool) {
        let mut replies = self
            .incomplete
            .lock()
            .expect("the incomplete replies are never held across a panic");
        *replies.entry(connection.to_owned()).or_default() += u64::from(incomplete);
    }

    /// Say whether this process holds back the steps of a connection.
    pub(crate) fn set_connection_paused(&self, connection: &str, paused: bool) {
        self.paused
            .lock()
            .expect("the paused connections are never held across a panic")
            .insert(connection.to_owned(), paused);
    }

    pub(crate) fn connection_paused(&self, connection: &str) -> bool {
        self.paused
            .lock()
            .expect("the paused connections are never held across a panic")
            .get(connection)
            .copied()
            .unwrap_or_default()
    }

    /// The names of the connections whose steps this process holds back.
    pub(crate) fn paused_connections(&self) -> Vec<String> {
        self.paused
            .lock()
            .expect("the paused connections are never held across a panic")
            .iter()
            .filter(|(_, paused)| **paused)
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Count one scrape-time read that failed.
    pub fn record_sample_failure(&self, sample: SampleKind) {
        count(&self.sample_failures, &[sample.as_str()]);
    }

    /// Render the Prometheus text exposition, with the dispatch queue, the held
    /// work and the work of each connection when each was sampled.
    #[must_use]
    pub fn render(
        &self,
        depth: Option<DispatchDepth>,
        holds: Option<RunHolds>,
        connections: Option<&[ConnectionLoad]>,
    ) -> String {
        let mut out = Exposition::new();
        for counter in [
            &self.admitted,
            &self.finished,
            &self.attempts,
            &self.automatic_repeats,
            &self.refusals,
            &self.sample_failures,
        ] {
            counter.write(&mut out).expect(DECLARATION);
        }
        self.refusals_by_check
            .counter()
            .write(&mut out)
            .expect(DECLARATION);
        out.header(
            "coordinator_dispatch_jobs",
            Some("Steps waiting to run, running, or held unknown, sampled at scrape."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        if let Some(depth) = depth {
            for (state, count) in [
                ("pending", depth.pending),
                ("leased", depth.leased),
                ("unknown", depth.unknown),
            ] {
                out.sample("coordinator_dispatch_jobs", &[("state", state)], count)
                    .expect(DECLARATION);
            }
        }
        out.header(
            "coordinator_runs_attention",
            Some("Runs in attention, by why, sampled at scrape."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        if let Some(holds) = holds {
            for (reason, count) in [
                ("definition-refused", holds.attention_definition_refused),
                ("other", holds.attention_other),
            ] {
                out.sample("coordinator_runs_attention", &[("reason", reason)], count)
                    .expect(DECLARATION);
            }
        }
        out.header(
            "coordinator_runs_restore_review_required",
            Some("Runs flagged for restore review, sampled at scrape."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        if let Some(holds) = holds {
            out.sample(
                "coordinator_runs_restore_review_required",
                &[],
                holds.restore_review_required,
            )
            .expect(DECLARATION);
        }
        out.header(
            "coordinator_hold_active",
            Some("1 while the restore or admissions hold is set, sampled at scrape."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        if let Some(holds) = holds {
            for (hold, active) in [
                ("restore", holds.restore_hold),
                ("admissions", holds.admissions_hold),
            ] {
                out.sample(
                    "coordinator_hold_active",
                    &[("hold", hold)],
                    u8::from(active),
                )
                .expect(DECLARATION);
            }
        }
        out.header(
            "coordinator_sending_held",
            Some("Whether this process was started without sending, 1 or 0."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        out.sample(
            "coordinator_sending_held",
            &[],
            u8::from(self.sending_held.load(Ordering::Relaxed)),
        )
        .expect(DECLARATION);
        out.header(
            "coordinator_oldest_due_age_seconds",
            Some("Seconds since the oldest pending job was due, or 0 when none is overdue, sampled at scrape."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        if let Some(holds) = holds {
            out.sample(
                "coordinator_oldest_due_age_seconds",
                &[],
                holds.oldest_due_age_seconds,
            )
            .expect(DECLARATION);
        }
        out.header(
            "coordinator_withdrawals_unconfirmed",
            Some("Review withdrawals still sent again after ten attempts without a confirmation, sampled at scrape."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        if let Some(holds) = holds {
            out.sample(
                "coordinator_withdrawals_unconfirmed",
                &[],
                holds.withdrawals_unconfirmed,
            )
            .expect(DECLARATION);
        }
        out.header(
            "coordinator_connection_oldest_due_age_seconds",
            Some("Seconds since the oldest pending step of a configured connection was due, or 0 when none is overdue, sampled at scrape."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        for load in connections.unwrap_or_default() {
            out.sample(
                "coordinator_connection_oldest_due_age_seconds",
                &[("connection", &load.connection)],
                load.oldest_due_age_seconds,
            )
            .expect(DECLARATION);
        }
        out.header(
            "coordinator_connection_running_steps",
            Some("Steps of a configured connection being sent now, sampled at scrape."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        for load in connections.unwrap_or_default() {
            out.sample(
                "coordinator_connection_running_steps",
                &[("connection", &load.connection)],
                load.running_steps,
            )
            .expect(DECLARATION);
        }
        out.header(
            "coordinator_connection_paused",
            Some("1 while this process holds back the steps of a configured connection, because its service failed three times in a row."),
            MetricKind::Gauge,
        )
        .expect(DECLARATION);
        for (connection, paused) in self
            .paused
            .lock()
            .expect("the paused connections are never held across a panic")
            .iter()
        {
            out.sample(
                "coordinator_connection_paused",
                &[("connection", connection)],
                u8::from(*paused),
            )
            .expect(DECLARATION);
        }
        out.header(
            "coordinator_replies_missing_declared_field_total",
            Some("Replies of a configured connection without a field that the workflow declares and keeps. The service may have renamed it."),
            MetricKind::Counter,
        )
        .expect(DECLARATION);
        for (connection, replies) in self
            .incomplete
            .lock()
            .expect("the incomplete replies are never held across a panic")
            .iter()
        {
            out.sample(
                "coordinator_replies_missing_declared_field_total",
                &[("connection", connection)],
                *replies,
            )
            .expect(DECLARATION);
        }
        out.finish()
    }
}

/// Count one event. Every value comes from a closed enum, so the space
/// admits it; a refusal would be a programming error, and is logged by
/// metric name alone, never by label value.
fn count(counter: &CounterVec, values: &[&str]) {
    if let Err(error) = counter.inc(values) {
        tracing::warn!(error = %error, "a metric series was refused");
    }
}

/// A counter family whose every label value is declared, so every series is
/// exposed from zero before its first event.
fn closed_counter<const N: usize>(
    name: &str,
    help: &str,
    label: &'static str,
    values: [&'static str; N],
) -> CounterVec {
    let declared: Vec<[&str; 1]> = values.iter().map(|value| [*value]).collect();
    let declared: Vec<&[&str]> = declared.iter().map(|value| value.as_slice()).collect();
    CounterVec::new(
        name,
        help,
        LabelSpace::closed_zero_filled(&[label], &declared).expect(DECLARATION),
    )
    .expect(DECLARATION)
}

/// What the metrics listener reads: the store the counters live in and the
/// dispatch queue is sampled from.
#[derive(Clone)]
pub struct MetricsState {
    pub store: Arc<Store>,
}

/// Serve the counters and the sampled gauges on the metrics listener. Every
/// read of one scrape shares one deadline. A read that fails is logged by its
/// error class alone, counted once, and leaves its gauges without samples.
pub async fn serve_metrics(State(state): State<MetricsState>) -> Response {
    let body = scrape(&state.store, ScrapeDeadline::from(Instant::now())).await;
    (
        [
            (CONTENT_TYPE, METRICS_CONTENT_TYPE),
            (CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// The exposition of one scrape whose database reads must finish before
/// `deadline`.
pub async fn scrape(store: &Store, deadline: ScrapeDeadline) -> String {
    let depth = sample(
        store.metrics(),
        SampleKind::DispatchQueue,
        deadline,
        store.dispatch_depth(deadline),
    )
    .await;
    let holds = sample(
        store.metrics(),
        SampleKind::RunHolds,
        deadline,
        store.run_holds(deadline),
    )
    .await;
    let connections = sample(
        store.metrics(),
        SampleKind::Connections,
        deadline,
        store.connection_load(deadline),
    )
    .await;
    store.metrics().render(depth, holds, connections.as_deref())
}

/// One read bounded by `deadline` on the client as well as the server, so a
/// wait for a pooled session cannot outlast the scrape. A read that starts
/// with no time left never starts.
async fn sample<T>(
    metrics: &Metrics,
    kind: SampleKind,
    deadline: ScrapeDeadline,
    read: impl Future<Output = Result<T, String>>,
) -> Option<T> {
    let class = match deadline.run(read).await {
        Ok(value) => return Some(value),
        Err(class) => class,
    };
    metrics.record_sample_failure(kind);
    tracing::warn!(
        sample = kind.as_str(),
        class = %class,
        "a scrape-time read failed; its gauges have no samples this scrape"
    );
    None
}

/// The operator-private router the metrics listener serves, with the public
/// listener's JSON body limit and security headers. It has no other route.
pub fn metrics_router(store: Arc<Store>) -> Router {
    metrics_router_with_posture(store, registry_platform_config::Posture::Production)
}

pub fn metrics_router_with_posture(
    store: Arc<Store>,
    posture: registry_platform_config::Posture,
) -> Router {
    Router::new()
        .route(METRICS_PATH, get(serve_metrics))
        .layer(registry_platform_httpsec::request_body_limit(65_536))
        .layer(registry_platform_httpsec::security_headers(
            registry_platform_httpsec::CspBuilder::deny_by_default(),
            posture,
        ))
        .with_state(MetricsState { store })
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_authcommon::FailedCheck;

    /// Every sample line the exposition carries, without its value.
    fn series(text: &str) -> Vec<&str> {
        text.lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| line.rsplit_once(' ').expect("a sample has a value").0)
            .collect()
    }

    fn load(connection: &str, oldest_due_age_seconds: i64, running_steps: i64) -> ConnectionLoad {
        ConnectionLoad {
            connection: connection.to_owned(),
            oldest_due_age_seconds,
            running_steps,
        }
    }

    #[test]
    fn the_label_set_is_closed_and_every_value_is_exposed_from_zero() {
        let metrics = Metrics::default();
        for connection in ["casework", "office"] {
            metrics.set_connection_paused(connection, false);
        }
        let text = metrics.render(
            Some(DispatchDepth::default()),
            Some(RunHolds::default()),
            Some(&[load("casework", 0, 0), load("office", 0, 0)]),
        );
        let mut expected = vec!["coordinator_runs_admitted_total".to_owned()];
        expected.extend(RunOutcome::ALL.map(|o| {
            format!(
                "coordinator_runs_finished_total{{state=\"{}\"}}",
                o.as_str()
            )
        }));
        expected.extend(StepAttempt::ALL.map(|a| {
            format!(
                "coordinator_step_attempts_total{{outcome=\"{}\"}}",
                a.as_str()
            )
        }));
        expected.extend(["breg", "casework"].map(|product| {
            format!("coordinator_automatic_repeats_total{{product=\"{product}\"}}")
        }));
        expected.extend(AuthenticationRefusal::ALL.map(|r| {
            format!(
                "coordinator_authentication_refusals_total{{reason=\"{}\"}}",
                r.as_str()
            )
        }));
        expected.extend(SampleKind::ALL.map(|sample| {
            format!(
                "coordinator_metrics_sample_failures_total{{sample=\"{}\"}}",
                sample.as_str()
            )
        }));
        expected.extend(FailedCheck::shared().map(|check| {
            format!(
                "coordinator_request_refusals_total{{check=\"{}\"}}",
                check.as_str()
            )
        }));
        expected.extend(
            ["pending", "leased", "unknown"]
                .map(|state| format!("coordinator_dispatch_jobs{{state=\"{state}\"}}")),
        );
        expected.extend(
            [
                "coordinator_runs_attention{reason=\"definition-refused\"}",
                "coordinator_runs_attention{reason=\"other\"}",
                "coordinator_runs_restore_review_required",
                "coordinator_hold_active{hold=\"restore\"}",
                "coordinator_hold_active{hold=\"admissions\"}",
                "coordinator_sending_held",
                "coordinator_oldest_due_age_seconds",
                "coordinator_withdrawals_unconfirmed",
                "coordinator_connection_oldest_due_age_seconds{connection=\"casework\"}",
                "coordinator_connection_oldest_due_age_seconds{connection=\"office\"}",
                "coordinator_connection_running_steps{connection=\"casework\"}",
                "coordinator_connection_running_steps{connection=\"office\"}",
                "coordinator_connection_paused{connection=\"casework\"}",
                "coordinator_connection_paused{connection=\"office\"}",
            ]
            .map(str::to_owned),
        );
        assert_eq!(series(&text), expected);
        assert!(text
            .lines()
            .filter(|line| !line.starts_with('#'))
            .all(|line| line.ends_with(" 0")));
    }

    #[test]
    fn recording_moves_only_the_named_series() {
        let metrics = Metrics::default();
        metrics.record_run_admitted();
        metrics.record_run_admitted();
        metrics.record_run_finished(RunOutcome::CancelledAfterEffect);
        metrics.record_step_attempt(StepAttempt::MaybeSent);
        metrics.record_step_attempt(StepAttempt::MaybeSent);
        metrics.record_step_attempt(StepAttempt::Unavailable);
        metrics.record_authentication_refusal(AuthenticationRefusal::Policy);
        let before = series(&metrics.render(None, None, None)).len();
        let text = metrics.render(None, None, None);
        assert_eq!(series(&text).len(), before, "recording adds no series");
        for line in [
            "coordinator_runs_admitted_total 2",
            "coordinator_runs_finished_total{state=\"cancelled-after-effect\"} 1",
            "coordinator_runs_finished_total{state=\"finished\"} 0",
            "coordinator_step_attempts_total{outcome=\"maybe-sent\"} 2",
            "coordinator_step_attempts_total{outcome=\"unavailable\"} 1",
            "coordinator_step_attempts_total{outcome=\"accepted\"} 0",
            "coordinator_authentication_refusals_total{reason=\"policy\"} 1",
            "coordinator_authentication_refusals_total{reason=\"refused\"} 0",
        ] {
            assert!(text.lines().any(|l| l == line), "{line} in {text}");
        }
    }

    /// The full scrape for a representative state, byte for byte.
    #[test]
    fn the_scrape_is_byte_stable() {
        let metrics = Metrics::default();
        metrics.set_connection_paused("casework", false);
        metrics.set_connection_paused("office", true);
        metrics.record_kept_reply("office", false);
        metrics.record_kept_reply("office", true);
        metrics.record_run_admitted();
        metrics.record_run_admitted();
        metrics.record_run_finished(RunOutcome::CancelledAfterEffect);
        metrics.record_step_attempt(StepAttempt::Accepted);
        metrics.record_authentication_refusal(AuthenticationRefusal::Policy);
        assert!(metrics
            .refusal_recorder()
            .record(FailedCheck::Operation)
            .is_some());
        let text = metrics.render(
            Some(DispatchDepth {
                pending: 5,
                leased: 0,
                unknown: 1,
            }),
            Some(RunHolds {
                attention_other: 2,
                attention_definition_refused: 3,
                restore_review_required: 4,
                restore_hold: true,
                admissions_hold: false,
                oldest_due_age_seconds: 90,
                withdrawals_unconfirmed: 4,
            }),
            Some(&[load("casework", 0, 1), load("office", 90, 2)]),
        );
        let refusals_by_check: String = std::iter::once(
            "# HELP coordinator_request_refusals_total Requests refused, by the check that failed.\n# TYPE coordinator_request_refusals_total counter\n".to_owned(),
        )
        .chain(FailedCheck::shared().map(|check| {
            format!(
                "coordinator_request_refusals_total{{check=\"{}\"}} {}\n",
                check.as_str(),
                u8::from(check == FailedCheck::Operation)
            )
        }))
        .collect();
        let head = "\
# HELP coordinator_runs_admitted_total Runs whose admission committed.
# TYPE coordinator_runs_admitted_total counter
coordinator_runs_admitted_total 2
# HELP coordinator_runs_finished_total Committed moves of a run into a terminal state, by that state.
# TYPE coordinator_runs_finished_total counter
coordinator_runs_finished_total{state=\"finished\"} 0
coordinator_runs_finished_total{state=\"failed\"} 0
coordinator_runs_finished_total{state=\"cancelled\"} 0
coordinator_runs_finished_total{state=\"cancelled-after-effect\"} 1
coordinator_runs_finished_total{state=\"expired\"} 0
# HELP coordinator_step_attempts_total Step attempts the worker made, by what each came to.
# TYPE coordinator_step_attempts_total counter
coordinator_step_attempts_total{outcome=\"accepted\"} 1
coordinator_step_attempts_total{outcome=\"transient\"} 0
coordinator_step_attempts_total{outcome=\"permanent\"} 0
coordinator_step_attempts_total{outcome=\"maybe-sent\"} 0
coordinator_step_attempts_total{outcome=\"unavailable\"} 0
coordinator_step_attempts_total{outcome=\"crashed\"} 0
# HELP coordinator_automatic_repeats_total Automatic repeats of commands in doubt marked for sending, by product.
# TYPE coordinator_automatic_repeats_total counter
coordinator_automatic_repeats_total{product=\"breg\"} 0
coordinator_automatic_repeats_total{product=\"casework\"} 0
# HELP coordinator_authentication_refusals_total Bearer credentials refused before a caller was resolved.
# TYPE coordinator_authentication_refusals_total counter
coordinator_authentication_refusals_total{reason=\"refused\"} 0
coordinator_authentication_refusals_total{reason=\"policy\"} 1
coordinator_authentication_refusals_total{reason=\"unavailable\"} 0
# HELP coordinator_metrics_sample_failures_total Scrape-time database reads that failed, by which read. A failed read leaves its gauges without samples.
# TYPE coordinator_metrics_sample_failures_total counter
coordinator_metrics_sample_failures_total{sample=\"dispatch-queue\"} 0
coordinator_metrics_sample_failures_total{sample=\"run-holds\"} 0
coordinator_metrics_sample_failures_total{sample=\"connections\"} 0
";
        let tail = "\
# HELP coordinator_dispatch_jobs Steps waiting to run, running, or held unknown, sampled at scrape.
# TYPE coordinator_dispatch_jobs gauge
coordinator_dispatch_jobs{state=\"pending\"} 5
coordinator_dispatch_jobs{state=\"leased\"} 0
coordinator_dispatch_jobs{state=\"unknown\"} 1
# HELP coordinator_runs_attention Runs in attention, by why, sampled at scrape.
# TYPE coordinator_runs_attention gauge
coordinator_runs_attention{reason=\"definition-refused\"} 3
coordinator_runs_attention{reason=\"other\"} 2
# HELP coordinator_runs_restore_review_required Runs flagged for restore review, sampled at scrape.
# TYPE coordinator_runs_restore_review_required gauge
coordinator_runs_restore_review_required 4
# HELP coordinator_hold_active 1 while the restore or admissions hold is set, sampled at scrape.
# TYPE coordinator_hold_active gauge
coordinator_hold_active{hold=\"restore\"} 1
coordinator_hold_active{hold=\"admissions\"} 0
# HELP coordinator_sending_held Whether this process was started without sending, 1 or 0.
# TYPE coordinator_sending_held gauge
coordinator_sending_held 0
# HELP coordinator_oldest_due_age_seconds Seconds since the oldest pending job was due, or 0 when none is overdue, sampled at scrape.
# TYPE coordinator_oldest_due_age_seconds gauge
coordinator_oldest_due_age_seconds 90
# HELP coordinator_withdrawals_unconfirmed Review withdrawals still sent again after ten attempts without a confirmation, sampled at scrape.
# TYPE coordinator_withdrawals_unconfirmed gauge
coordinator_withdrawals_unconfirmed 4
# HELP coordinator_connection_oldest_due_age_seconds Seconds since the oldest pending step of a configured connection was due, or 0 when none is overdue, sampled at scrape.
# TYPE coordinator_connection_oldest_due_age_seconds gauge
coordinator_connection_oldest_due_age_seconds{connection=\"casework\"} 0
coordinator_connection_oldest_due_age_seconds{connection=\"office\"} 90
# HELP coordinator_connection_running_steps Steps of a configured connection being sent now, sampled at scrape.
# TYPE coordinator_connection_running_steps gauge
coordinator_connection_running_steps{connection=\"casework\"} 1
coordinator_connection_running_steps{connection=\"office\"} 2
# HELP coordinator_connection_paused 1 while this process holds back the steps of a configured connection, because its service failed three times in a row.
# TYPE coordinator_connection_paused gauge
coordinator_connection_paused{connection=\"casework\"} 0
coordinator_connection_paused{connection=\"office\"} 1
# HELP coordinator_replies_missing_declared_field_total Replies of a configured connection without a field that the workflow declares and keeps. The service may have renamed it.
# TYPE coordinator_replies_missing_declared_field_total counter
coordinator_replies_missing_declared_field_total{connection=\"office\"} 1
";
        assert_eq!(text, format!("{head}{refusals_by_check}{tail}"));
    }

    #[test]
    fn the_dispatch_queue_is_exposed_only_when_it_was_sampled() {
        let metrics = Metrics::default();
        let unsampled = metrics.render(None, None, None);
        assert!(unsampled.contains("# TYPE coordinator_dispatch_jobs gauge"));
        assert!(!unsampled.contains("coordinator_dispatch_jobs{"));
        let sampled = metrics.render(
            Some(DispatchDepth {
                pending: 3,
                leased: 1,
                unknown: 2,
            }),
            None,
            None,
        );
        assert!(sampled.contains("coordinator_dispatch_jobs{state=\"pending\"} 3"));
        assert!(sampled.contains("coordinator_dispatch_jobs{state=\"leased\"} 1"));
        assert!(sampled.contains("coordinator_dispatch_jobs{state=\"unknown\"} 2"));
    }

    #[test]
    fn held_work_is_exposed_only_when_it_was_sampled() {
        let metrics = Metrics::default();
        let unsampled = metrics.render(None, None, None);
        for name in [
            "coordinator_runs_attention",
            "coordinator_runs_restore_review_required",
            "coordinator_hold_active",
            "coordinator_oldest_due_age_seconds",
            "coordinator_withdrawals_unconfirmed",
            "coordinator_connection_oldest_due_age_seconds",
            "coordinator_connection_running_steps",
        ] {
            assert!(
                unsampled.contains(&format!("# TYPE {name} gauge")),
                "{name}"
            );
            assert!(
                !series(&unsampled).iter().any(|line| line.starts_with(name)),
                "{name} has no sample without a read"
            );
        }
    }

    #[test]
    fn only_terminal_run_states_and_known_refusal_codes_map_to_labels() {
        for state in RunOutcome::ALL {
            assert_eq!(RunOutcome::from_state(state.as_str()), Some(state));
        }
        for state in ["running", "attention", "cancel-requested", "", "FINISHED"] {
            assert_eq!(RunOutcome::from_state(state), None, "{state}");
        }
        assert_eq!(
            AuthenticationRefusal::from_code("access.unauthenticated"),
            AuthenticationRefusal::Refused
        );
        assert_eq!(
            AuthenticationRefusal::from_code("access.denied"),
            AuthenticationRefusal::Policy
        );
        assert_eq!(
            AuthenticationRefusal::from_code("access.unavailable"),
            AuthenticationRefusal::Unavailable
        );
    }
}
