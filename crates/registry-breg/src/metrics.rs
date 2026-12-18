// SPDX-License-Identifier: Apache-2.0
//! Opt-in operational metrics for Base Registry Engine.
//!
//! The registry below only ever serves the operator-private metrics listener
//! started by an explicit `metricsListener` runtime configuration member. It
//! is a separate binding rather than a route on the Registry listener, so the
//! public Registry contract on that listener is unchanged and reaching the
//! counters requires reaching a different socket.
//!
//! Series labels are closed by construction: the route label is only ever the
//! axum [`MatchedPath`] template the router actually matched (or a single
//! fixed `unmatched` label), the method label is a fixed vocabulary, and the
//! status label is one of three coarse classes. Request paths, query values,
//! principals, record identifiers, and problem codes never become labels, so
//! a caller cannot write arbitrary text into a series and the series count is
//! bounded by the route table regardless of traffic. The refusal counter
//! `breg_request_refusals_total` carries one `check` label from the closed
//! `FailedCheck` set. The pool gauges are
//! republished from the live pool at scrape time and carry only a fixed state
//! label.
//!
//! The worker and queue gauges carry one fixed label each, from
//! [`ProgressWorker`] and [`PendingQueue`]. A worker's age is read from the
//! handle its loop notes successes on. Queue ages, Record-timer state, hook
//! delivery counts, and import run counts are read on each scrape through one
//! pooled connection and one `READ COMMITTED READ ONLY` transaction when all
//! reads succeed, sharing one five-second scrape deadline with a matching
//! server-side statement timeout so a slow query is cancelled on the server.
//! Each sample still fails independently: after a database error, the aborted
//! transaction is rolled back and subsequent samples open a fresh read-only
//! transaction on the connection while time remains. A sample that starts with
//! no time left counts as failed. A failed sample is omitted rather than
//! rendered as an empty queue, and emits a closed operational event without
//! erasing an independent successful sample. The hook delivery and import run
//! counts span every delivery and every run: the run count has no creator or
//! access context label, although the run endpoints are creator-scoped. A
//! failed sample is counted in `breg_metrics_sample_failures_total`. The
//! package info series carries the single `sha256:` digest of the package this
//! process verified at startup, so it adds one series per process.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::{MatchedPath, State},
    http::{header::CONTENT_TYPE, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

use registry_platform_authcommon::{FailedCheck, RefusalRecorder};
use registry_platform_metrics::{
    sample_error_class, Exposition, HistogramSnapshot, MetricKind, ScrapeDeadline, SumCountOrder,
    CLASS_NO_TIME_LEFT, CLASS_POOL, CONTENT_TYPE as METRICS_MEDIA_TYPE,
};

use crate::postgres::RuntimePool;

/// Route label used when no registered route template matched the request.
pub(crate) const UNMATCHED_ROUTE: &str = "unmatched";

/// One database instant for runnable ages and package-blocked application work.
pub(crate) struct QueueSample {
    ages: Vec<(PendingQueue, f64)>,
    blocked_application_jobs: Option<i64>,
    timer: Option<TimerSample>,
    hook_deliveries: Option<[i64; HOOK_DELIVERY_STATES.len()]>,
    ingestion_runs: Option<[i64; INGESTION_RUN_STATES.len()]>,
}

impl QueueSample {
    /// A sample with no queue reading, for the scrape in which the queue
    /// read failed. The other samples are added to it.
    fn unsampled() -> Self {
        Self {
            ages: Vec::new(),
            blocked_application_jobs: None,
            timer: None,
            hook_deliveries: None,
            ingestion_runs: None,
        }
    }
}

/// The delivery states of `registry_webhook_delivery_state`, in the order
/// the sample reports them.
const HOOK_DELIVERY_STATES: [&str; 5] =
    ["pending", "leased", "delivered", "dead-lettered", "expired"];
/// The run states a run document renders, in the order the sample reports
/// them. An open run whose binding a successor package retired counts as
/// blocked, as it does everywhere a run is rendered.
const INGESTION_RUN_STATES: [&str; 4] = ["open", "complete", "cancelled", "blocked"];

/// The samples whose failure `breg_metrics_sample_failures_total` counts.
#[derive(Clone, Copy)]
enum SampleKind {
    Queue,
    Timer,
    HookDelivery,
    IngestionRun,
}

impl SampleKind {
    const ALL: [Self; 4] = [
        Self::Queue,
        Self::Timer,
        Self::HookDelivery,
        Self::IngestionRun,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Queue => "queue",
            Self::Timer => "record-timer",
            Self::HookDelivery => "hook-delivery",
            Self::IngestionRun => "ingestion-run",
        }
    }
}

const TIMER_STATUS_SCAN_MAXIMUM: i64 = 10_000;
const TIMER_STATUS_SCAN_SENTINEL: i64 = TIMER_STATUS_SCAN_MAXIMUM + 1;
const TIMER_STATES: [&str; 8] = [
    "pending",
    "leased",
    "completed",
    "refused",
    "blocked",
    "cancelled",
    "superseded",
    "missed",
];
const TIMER_BLOCK_KINDS: [&str; 2] = ["technical", "configuration"];

struct TimerSample {
    observed_live_lease_owners: i64,
    oldest_due_lag_seconds: Option<f64>,
    occurrence_counts: [i64; 8],
    block_counts: [i64; 2],
    current_executed_attempts: i64,
    retained_attempts: i64,
    stale_current_occurrences: i64,
    control_state: &'static str,
    control_compatible: bool,
    counts_truncated: bool,
}

/// Upper bounds, in seconds, of the request duration histogram.
const DURATION_BUCKETS: [f64; 9] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0];

/// In-process request counters, a duration histogram, and live pool gauges.
///
/// Series are keyed only by the closed label set described on this module, so
/// the registry is bounded by the route table regardless of traffic and needs
/// no eviction.
pub struct Metrics {
    series: Mutex<BTreeMap<HttpSeriesKey, HttpSeries>>,
    /// The refusal counter this registry publishes as
    /// `breg_request_refusals_total`. A served registry shares the process
    /// recorder that the request boundary counts into.
    refusals: Arc<RefusalRecorder>,
    /// The pool the metrics scrape handler samples immediately before each
    /// render. `None` for registries that are never served on the metrics
    /// listener (for example, a focused unit test).
    pool: Option<RuntimePool>,
    /// The background workers this process runs, each with the handle its
    /// loop notes a completed iteration on.
    workers: Vec<(ProgressWorker, Arc<LastSuccess>)>,
    /// Held while one scrape samples operational state, so concurrent scrapes
    /// wait for each other and the metrics listener never holds more than one
    /// pool connection at a time.
    queue_sample: tokio::sync::Mutex<()>,
    /// The digest of the package this process verified at startup, published
    /// as `breg_active_package_info`.
    active_package_digest: Option<String>,
    /// Failed samples since this process started, indexed by [`SampleKind`].
    sample_failures: [AtomicU64; SampleKind::ALL.len()],
}

/// The process-wide refusal recorder: the one counter family and the one log
/// budget that every refused request in this process shares, whichever router
/// served it. It is built once with the shared checks and BReg's membership
/// check, so the closed label space is valid by construction.
pub(crate) fn process_refusal_recorder() -> &'static Arc<RefusalRecorder> {
    static RECORDER: OnceLock<Arc<RefusalRecorder>> = OnceLock::new();
    RECORDER.get_or_init(|| Arc::new(new_refusal_recorder()))
}

fn new_refusal_recorder() -> RefusalRecorder {
    RefusalRecorder::with_additional_checks("breg", &[FailedCheck::Membership])
        .expect("the refusal counter's closed label space is valid")
}

impl Default for Metrics {
    /// A registry with a private refusal counter, for tests that read a
    /// deterministic exposition. A served registry is built by
    /// [`Metrics::new`].
    fn default() -> Self {
        Self {
            series: Mutex::default(),
            refusals: Arc::new(new_refusal_recorder()),
            pool: None,
            workers: Vec::new(),
            queue_sample: tokio::sync::Mutex::new(()),
            active_package_digest: None,
            sample_failures: Default::default(),
        }
    }
}

/// A background worker reported by `breg_worker_last_success_age_seconds`.
///
/// The worker label is one of these fixed values, so the series count is
/// bounded by the workers a process can run.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum ProgressWorker {
    Hook,
    RecordTimer,
    AttachmentVerification,
    Review,
    SubjectAccessLogRetention,
    ExternalProjectionRetention,
    ExternalRefresh,
}

impl ProgressWorker {
    pub const ALL: [Self; 7] = [
        Self::Hook,
        Self::RecordTimer,
        Self::AttachmentVerification,
        Self::Review,
        Self::SubjectAccessLogRetention,
        Self::ExternalProjectionRetention,
        Self::ExternalRefresh,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Hook => "hook",
            Self::RecordTimer => "record-timer",
            Self::AttachmentVerification => "attachment-verification",
            Self::Review => "review",
            Self::SubjectAccessLogRetention => "subject-access-log-retention",
            Self::ExternalProjectionRetention => "external-projection-retention",
            Self::ExternalRefresh => "external-refresh",
        }
    }
}

/// A durable work queue reported by `breg_queue_oldest_pending_age_seconds`.
///
/// The queue label is one of these fixed values, so the series count is
/// bounded by the queues the schema holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum PendingQueue {
    HookDelivery,
    ReviewSubmission,
    ReviewApplication,
}

impl PendingQueue {
    pub const ALL: [Self; 3] = [
        Self::HookDelivery,
        Self::ReviewSubmission,
        Self::ReviewApplication,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::HookDelivery => "hook-delivery",
            Self::ReviewSubmission => "review-submission",
            Self::ReviewApplication => "review-application",
        }
    }
}

/// When one background worker last completed an iteration without failure,
/// idle or not, on this process's monotonic clock.
#[derive(Debug, Default)]
pub struct LastSuccess(Mutex<Option<Instant>>);

impl LastSuccess {
    /// Note one iteration that completed without failure.
    pub fn record(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
    }

    /// Time since the last noted success, or `None` before the first.
    #[must_use]
    pub fn age(&self) -> Option<Duration> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .map(|succeeded| succeeded.elapsed())
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct HttpSeriesKey {
    route: String,
    method: &'static str,
    status: &'static str,
}

#[derive(Default)]
struct HttpSeries {
    requests: u64,
    duration_sum: f64,
    bucket_counts: [u64; DURATION_BUCKETS.len()],
}

impl Metrics {
    /// A registry that serves the metrics listener: it samples `pool` on every
    /// scrape to publish the pool gauges.
    pub(crate) fn new(pool: RuntimePool) -> Self {
        Self {
            pool: Some(pool),
            refusals: Arc::clone(process_refusal_recorder()),
            ..Self::default()
        }
    }

    /// A registry without a pool that publishes the process refusal counter,
    /// so a test can read what the request boundary counted.
    #[doc(hidden)]
    #[must_use]
    pub fn without_pool_for_test() -> Self {
        Self {
            refusals: Arc::clone(process_refusal_recorder()),
            ..Self::default()
        }
    }

    #[cfg(feature = "postgres-test")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_pool_for_test(pool: RuntimePool) -> Self {
        Self::new(pool)
    }

    /// Report `worker`'s progress from the handle its loop notes successes
    /// on.
    #[must_use]
    pub fn with_worker_progress(
        mut self,
        worker: ProgressWorker,
        last_success: Arc<LastSuccess>,
    ) -> Self {
        self.workers.push((worker, last_success));
        self
    }

    /// Report the digest of the package this process verified at startup.
    /// `package_digest` is the verified `sha256:` identity, a fixed token
    /// that is safe to publish as a label value.
    #[must_use]
    pub fn with_active_package(mut self, package_digest: &str) -> Self {
        debug_assert!(
            package_digest
                .strip_prefix("sha256:")
                .is_some_and(|hex| hex.len() == 64
                    && hex
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))),
            "the active package digest is a verified sha256 identity"
        );
        self.active_package_digest = Some(package_digest.to_owned());
        self
    }

    /// Record one served request. `route` must come from
    /// [`route_template`] so the label set stays closed.
    pub(crate) fn record_http(
        &self,
        route: &str,
        method: &'static str,
        status: &'static str,
        elapsed: Duration,
    ) {
        let key = HttpSeriesKey {
            route: route.to_owned(),
            method,
            status,
        };
        let seconds = elapsed.as_secs_f64();
        let mut series = self
            .series
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = series.entry(key).or_default();
        entry.requests += 1;
        entry.duration_sum += seconds;
        for (count, bound) in entry.bucket_counts.iter_mut().zip(DURATION_BUCKETS) {
            if seconds <= bound {
                *count += 1;
            }
        }
    }

    /// Render the Prometheus text exposition of the current registry, with
    /// the queue ages when they were sampled for this scrape.
    pub(crate) fn render(&self, queue_sample: Option<&QueueSample>) -> String {
        let series = self
            .series
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out = Exposition::new();
        declare(
            &mut out,
            "breg_http_requests_total",
            "Requests served by the Registry boundary.",
            MetricKind::Counter,
        );
        for (key, value) in series.iter() {
            sample(
                &mut out,
                "breg_http_requests_total",
                &key.labels(),
                value.requests,
            );
        }
        declare(
            &mut out,
            "breg_http_request_duration_seconds",
            "Request duration at the Registry boundary.",
            MetricKind::Histogram,
        );
        for (key, value) in series.iter() {
            out.histogram(
                "breg_http_request_duration_seconds",
                &key.labels(),
                &DURATION_BUCKETS,
                &HistogramSnapshot {
                    cumulative: value.bucket_counts.to_vec(),
                    count: value.requests,
                    sum: value.duration_sum,
                },
                SumCountOrder::SumThenCount,
            )
            .expect(DECLARATION);
        }
        declare(
            &mut out,
            "breg_pool_connections",
            "Runtime pool connections by state.",
            MetricKind::Gauge,
        );
        // Sampled fresh on every scrape rather than cached from request
        // handling, so the gauges reflect the pool's state at scrape time. A
        // registry built without a pool (see `Metrics::default`) has nothing
        // to sample and leaves the gauges at their initial zero.
        let status = self.pool.as_ref().map(RuntimePool::status);
        for (state, count) in [
            ("maximum-size", status.as_ref().map(|s| s.max_size)),
            ("size", status.as_ref().map(|s| s.size)),
            ("available", status.as_ref().map(|s| s.available)),
            ("waiting", status.as_ref().map(|s| s.waiting)),
        ] {
            sample(
                &mut out,
                "breg_pool_connections",
                &[("state", state)],
                count.unwrap_or(0),
            );
        }
        declare(
            &mut out,
            "breg_worker_last_success_age_seconds",
            "Seconds since each background worker last completed an iteration without failure; absent until the first.",
            MetricKind::Gauge,
        );
        for (worker, last_success) in &self.workers {
            if let Some(age) = last_success.age() {
                sample(
                    &mut out,
                    "breg_worker_last_success_age_seconds",
                    &[("worker", worker.label())],
                    age.as_secs_f64(),
                );
            }
        }
        declare(
            &mut out,
            "breg_queue_oldest_pending_age_seconds",
            "Seconds the oldest due item in each queue has waited to be claimed, sampled at scrape; zero when none is due.",
            MetricKind::Gauge,
        );
        for (queue, seconds) in queue_sample
            .map(|sample| sample.ages.as_slice())
            .unwrap_or_default()
        {
            sample(
                &mut out,
                "breg_queue_oldest_pending_age_seconds",
                &[("queue", queue.label())],
                *seconds,
            );
        }
        declare(
            &mut out,
            "breg_proposal_application_blocked_jobs",
            "Application jobs closed or held by a package change on the current submitted proposal, sampled at scrape.",
            MetricKind::Gauge,
        );
        if let Some(blocked) = queue_sample.and_then(|sample| sample.blocked_application_jobs) {
            sample(
                &mut out,
                "breg_proposal_application_blocked_jobs",
                &[],
                blocked,
            );
        }
        for (name, help) in [
            (
                "breg_record_timer_observed_live_lease_owners",
                "Distinct observed current live lease owners, not a census of running replicas.",
            ),
            (
                "breg_record_timer_oldest_due_lag_seconds",
                "Seconds since the oldest sampled current due timer became due according to PostgreSQL; absent when none is due.",
            ),
            (
                "breg_record_timer_current_occurrences",
                "Current timer occurrences in the bounded sample by closed state and block kind.",
            ),
            (
                "breg_record_timer_current_executed_attempts",
                "Cumulative executed attempts recorded on the bounded current-occurrence sample; a gauge, not a monotonic retry counter.",
            ),
            (
                "breg_record_timer_retained_attempts",
                "Retained value-free attempt details for the bounded current-occurrence sample.",
            ),
            (
                "breg_record_timer_stale_current_occurrences",
                "Current unfinished occurrences whose cached policy revision differs from the open binding.",
            ),
            (
                "breg_record_timer_control_compatible",
                "Whether the durable timer protocol, bound instance epoch, and active package match this process.",
            ),
            (
                "breg_record_timer_counts_truncated",
                "Whether current occurrence, attempt, or lease-owner counts reached the bounded sample ceiling.",
            ),
        ] {
            declare(&mut out, name, help, MetricKind::Gauge);
        }
        if let Some(timer) = queue_sample.and_then(|sample| sample.timer.as_ref()) {
            sample(
                &mut out,
                "breg_record_timer_observed_live_lease_owners",
                &[],
                timer.observed_live_lease_owners,
            );
            if let Some(seconds) = timer.oldest_due_lag_seconds {
                sample(
                    &mut out,
                    "breg_record_timer_oldest_due_lag_seconds",
                    &[],
                    seconds,
                );
            }
            for (state, count) in TIMER_STATES.into_iter().zip(timer.occurrence_counts) {
                if state == "blocked" {
                    for (block_kind, blocked) in
                        TIMER_BLOCK_KINDS.into_iter().zip(timer.block_counts)
                    {
                        sample(
                            &mut out,
                            "breg_record_timer_current_occurrences",
                            &[("state", state), ("block_kind", block_kind)],
                            blocked,
                        );
                    }
                } else {
                    sample(
                        &mut out,
                        "breg_record_timer_current_occurrences",
                        &[("state", state), ("block_kind", "none")],
                        count,
                    );
                }
            }
            sample(
                &mut out,
                "breg_record_timer_current_executed_attempts",
                &[],
                timer.current_executed_attempts,
            );
            sample(
                &mut out,
                "breg_record_timer_retained_attempts",
                &[],
                timer.retained_attempts,
            );
            sample(
                &mut out,
                "breg_record_timer_stale_current_occurrences",
                &[],
                timer.stale_current_occurrences,
            );
            sample(
                &mut out,
                "breg_record_timer_control_compatible",
                &[("state", timer.control_state)],
                u8::from(timer.control_compatible),
            );
            sample(
                &mut out,
                "breg_record_timer_counts_truncated",
                &[],
                u8::from(timer.counts_truncated),
            );
        }
        declare(
            &mut out,
            "breg_hook_deliveries",
            "Outbound hook deliveries by state, sampled at scrape; dead-lettered deliveries wait for an operator.",
            MetricKind::Gauge,
        );
        if let Some(counts) = queue_sample.and_then(|sample| sample.hook_deliveries) {
            for (state, count) in HOOK_DELIVERY_STATES.into_iter().zip(counts) {
                sample(&mut out, "breg_hook_deliveries", &[("state", state)], count);
            }
        }
        declare(
            &mut out,
            "breg_ingestion_runs",
            "Import runs by state across every creator, sampled at scrape.",
            MetricKind::Gauge,
        );
        if let Some(counts) = queue_sample.and_then(|sample| sample.ingestion_runs) {
            for (state, count) in INGESTION_RUN_STATES.into_iter().zip(counts) {
                sample(&mut out, "breg_ingestion_runs", &[("state", state)], count);
            }
        }
        declare(
            &mut out,
            "breg_metrics_sample_failures_total",
            "Scrape-time database samples that failed since this process started, by sample.",
            MetricKind::Counter,
        );
        for kind in SampleKind::ALL {
            sample(
                &mut out,
                "breg_metrics_sample_failures_total",
                &[("sample", kind.label())],
                self.sample_failures[kind as usize].load(Ordering::Relaxed),
            );
        }
        declare(
            &mut out,
            "breg_active_package_info",
            "The package this process verified at startup, by digest.",
            MetricKind::Gauge,
        );
        if let Some(digest) = &self.active_package_digest {
            sample(
                &mut out,
                "breg_active_package_info",
                &[("package_digest", digest)],
                1_u8,
            );
        }
        self.refusals.counter().write(&mut out).expect(DECLARATION);
        out.finish()
    }

    /// Sample how long the oldest due item in each queue has waited, at one
    /// database instant, with the timer, hook delivery and import samples.
    /// `None` when this registry has no pool. A sample that could not be read
    /// is left out of that scrape, so its series go stale rather than
    /// reporting an empty queue, and its failure is counted and emits a
    /// closed operational event. The samples fail independently.
    pub(crate) async fn sample_queues(&self) -> Option<QueueSample> {
        let pool = self.pool.as_ref()?;
        Some(
            self.with_scrape_deadline(|deadline| self.sample_queues_before(pool, deadline))
                .await,
        )
    }

    /// Run `sample` holding the sampling lock, with a deadline that starts
    /// once the lock is held. A scrape that waited behind another one still
    /// gets its whole budget, so lock contention never counts as a failed
    /// read.
    async fn with_scrape_deadline<T, Fut>(&self, sample: impl FnOnce(ScrapeDeadline) -> Fut) -> T
    where
        Fut: std::future::Future<Output = T>,
    {
        let _sampling = self.queue_sample.lock().await;
        sample(ScrapeDeadline::from(Instant::now())).await
    }

    /// [`Self::sample_queues`] with every read bounded by one `deadline`,
    /// which also bounds each read's server-side statement timeout. A read
    /// that starts with no time left never starts.
    ///
    /// Healthy scrapes run all four reads on one pooled connection inside one
    /// `READ COMMITTED READ ONLY` transaction. Each sample still fails
    /// independently: after a database error, the aborted transaction rolls
    /// back before the next sample starts a fresh read-only transaction.
    async fn sample_queues_before(
        &self,
        pool: &RuntimePool,
        deadline: ScrapeDeadline,
    ) -> QueueSample {
        use crate::startup::OperationalEvent;

        let mut session = SampleSession::new(pool.clone());
        // Each sample stands alone: a queue failure leaves out only the queue
        // series, and the timer, hook and import samples still run.
        let mut sample = self
            .sample_with_session(
                SampleKind::Queue,
                OperationalEvent::MetricsQueueSampleFailed,
                deadline,
                &mut session,
                |client| Box::pin(read_queues_on_client(client)),
            )
            .await
            .unwrap_or_else(QueueSample::unsampled);
        let digest = self.active_package_digest.clone();
        sample.timer = self
            .sample_with_session(
                SampleKind::Timer,
                OperationalEvent::MetricsTimerSampleFailed,
                deadline,
                &mut session,
                move |client| {
                    Box::pin(async move { read_timer_sample(client, digest.as_deref()).await })
                },
            )
            .await;
        sample.hook_deliveries = self
            .sample_with_session(
                SampleKind::HookDelivery,
                OperationalEvent::MetricsHookDeliverySampleFailed,
                deadline,
                &mut session,
                |client| Box::pin(read_hook_deliveries_on_client(client)),
            )
            .await;
        sample.ingestion_runs = self
            .sample_with_session(
                SampleKind::IngestionRun,
                OperationalEvent::MetricsIngestionRunSampleFailed,
                deadline,
                &mut session,
                |client| Box::pin(read_ingestion_runs_on_client(client)),
            )
            .await;
        session.finish(deadline).await;
        sample
    }

    /// Run one read before `deadline` on `session`. A failure or timeout is
    /// counted once and logged by its error class, never by query text or row
    /// data, leaves the sample without a value, and recovers or discards the
    /// session before the next sample runs.
    async fn sample_with_session<T, F>(
        &self,
        kind: SampleKind,
        event: crate::startup::OperationalEvent,
        deadline: ScrapeDeadline,
        session: &mut SampleSession,
        read: F,
    ) -> Option<T>
    where
        F: for<'c> FnOnce(
            &'c tokio_postgres::Client,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, String>> + Send + 'c>,
        >,
    {
        let result = deadline
            .run(async {
                let client = session.ensure_transaction(deadline).await?;
                read(client).await
            })
            .await;
        let class = match result {
            Ok(value) => return Some(value),
            Err(class) => class,
        };
        session.recover_after_error(deadline).await;
        self.note_sample_failure(kind);
        event.emit_metrics_sample_failure(&class);
        None
    }

    fn note_sample_failure(&self, kind: SampleKind) {
        self.sample_failures[kind as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// Minimum elapsed scrape budget (in milliseconds) before refreshing
/// `SET LOCAL statement_timeout` between statements in the same read-only
/// scrape transaction.
const STATEMENT_TIMEOUT_REFRESH_DELTA_MS: u64 = 50;

fn begin_sample_sql(milliseconds: u64) -> String {
    format!(
        "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY; SET LOCAL statement_timeout = '{milliseconds}ms'"
    )
}

fn refresh_statement_timeout_sql(milliseconds: u64) -> String {
    format!("SET LOCAL statement_timeout = '{milliseconds}ms'")
}

const fn should_refresh_statement_timeout(last_set_ms: u64, remaining_ms: u64) -> bool {
    last_set_ms.saturating_sub(remaining_ms) >= STATEMENT_TIMEOUT_REFRESH_DELTA_MS
}

/// Holds one pooled connection under [`QueryCancellationGuard`] for a single
/// metrics scrape, reusing one `READ COMMITTED READ ONLY` transaction across
/// healthy samples while rolling back or discarding on error so no dirty or
/// in-transaction connection ever returns to the pool.
struct SampleSession {
    pool: RuntimePool,
    guard: Option<crate::postgres::cancellation::QueryCancellationGuard>,
    in_transaction: bool,
    last_statement_timeout_ms: Option<u64>,
}

impl SampleSession {
    fn new(pool: RuntimePool) -> Self {
        Self {
            pool,
            guard: None,
            in_transaction: false,
            last_statement_timeout_ms: None,
        }
    }

    async fn ensure_transaction(
        &mut self,
        deadline: ScrapeDeadline,
    ) -> Result<&tokio_postgres::Client, String> {
        let remaining_ms = deadline
            .statement_timeout_milliseconds()
            .ok_or_else(|| CLASS_NO_TIME_LEFT.to_owned())?;
        if self.guard.is_none() {
            let client = self.pool.get().await.map_err(|_| CLASS_POOL.to_owned())?;
            self.guard = Some(crate::postgres::cancellation::QueryCancellationGuard::new(
                self.pool.clone(),
                client,
            ));
        }
        let guard = self
            .guard
            .as_mut()
            .expect("the scrape session holds its guarded client");
        if !self.in_transaction {
            // Mark in-transaction before sending BEGIN so dropping this future
            // on timeout leaves the guard armed and discards the session.
            self.in_transaction = true;
            guard
                .client()
                .batch_execute(&begin_sample_sql(remaining_ms))
                .await
                .map_err(|error| database_error_class(&error))?;
            self.last_statement_timeout_ms = Some(remaining_ms);
        } else if self
            .last_statement_timeout_ms
            .is_none_or(|last| should_refresh_statement_timeout(last, remaining_ms))
        {
            guard
                .client()
                .batch_execute(&refresh_statement_timeout_sql(remaining_ms))
                .await
                .map_err(|error| database_error_class(&error))?;
            self.last_statement_timeout_ms = Some(remaining_ms);
        }
        Ok(guard.client())
    }

    async fn recover_after_error(&mut self, deadline: ScrapeDeadline) {
        if !self.in_transaction {
            return;
        }
        if deadline.statement_timeout_milliseconds().is_none() {
            // No budget left: drop the guard armed so any still-running
            // statement is cancelled, drained, and discarded.
            self.discard();
            return;
        }
        let rolled_back = match self.guard.as_mut() {
            Some(guard) => deadline
                .run(async {
                    guard
                        .client()
                        .batch_execute("ROLLBACK")
                        .await
                        .map_err(|error| database_error_class(&error))
                })
                .await
                .is_ok(),
            None => false,
        };
        if rolled_back {
            self.in_transaction = false;
            self.last_statement_timeout_ms = None;
        } else {
            self.discard();
        }
    }

    async fn finish(mut self, deadline: ScrapeDeadline) {
        if self.in_transaction {
            let committed = match self.guard.as_mut() {
                Some(guard) => deadline
                    .run(async {
                        guard
                            .client()
                            .batch_execute("COMMIT")
                            .await
                            .map_err(|error| database_error_class(&error))
                    })
                    .await
                    .is_ok(),
                None => false,
            };
            if committed {
                self.in_transaction = false;
                if let Some(guard) = self.guard.as_mut() {
                    guard.disarm();
                }
            } else {
                self.discard();
            }
        } else if let Some(guard) = self.guard.as_mut() {
            guard.disarm();
        }
    }

    fn discard(&mut self) {
        self.in_transaction = false;
        self.last_statement_timeout_ms = None;
        drop(self.guard.take());
    }
}

/// The error class of a driver error: never its text, which can carry query
/// text or row data.
fn database_error_class(error: &tokio_postgres::Error) -> String {
    sample_error_class(
        error.code().map(tokio_postgres::error::SqlState::code),
        error.is_closed(),
    )
}

/// Read every queue age in one bounded, read-only statement. The due
/// predicates follow each worker's claim, so work scheduled for a later
/// retry does not count as waiting. A hook lease that expired is claimable
/// again, so it has waited since its lease expired. A review submission claim
/// extends its lease without advancing `next_attempt_at`, so a claimable
/// submission has waited since the later of the two; `GREATEST` ignores a
/// NULL lease.
async fn read_queues_on_client(
    client: &impl tokio_postgres::GenericClient,
) -> Result<QueueSample, String> {
    let row = client
        .query_one(
            &format!(
                "SELECT
                    COALESCE((SELECT EXTRACT(EPOCH FROM transaction_timestamp()
                                      - MIN(CASE WHEN state.state = 'pending'
                                                 THEN state.next_attempt_at
                                                 ELSE state.lease_expires_at END))::float8
                                FROM {schema}.registry_webhook_delivery_state state
                               WHERE (state.state = 'pending'
                                      AND state.next_attempt_at <= transaction_timestamp())
                                  OR (state.state = 'leased'
                                      AND state.lease_expires_at <= transaction_timestamp())), 0),
                    COALESCE((SELECT EXTRACT(EPOCH FROM transaction_timestamp()
                                      - MIN(GREATEST(s.next_attempt_at, s.lease_until)))::float8
                                FROM registry_internal.registry_proposal_review_submissions s
                               WHERE s.state IN ('pending','submitting','uncertain','cancelling')
                                 AND {submission_claimable}), 0),
                    COALESCE((SELECT EXTRACT(EPOCH FROM transaction_timestamp()
                                      - MIN(q.next_attempt_at))::float8
                                FROM registry_internal.registry_proposal_application_jobs q
                                JOIN registry_internal.registry_proposal_state p USING(action_id,proposal_id)
                               WHERE q.state IN ('queued','applying')
                                 AND q.attempt_count < q.maximum_attempts
                                 AND p.state='submitted' AND p.submission_version=q.submission_version
                                 AND p.blocked_reason IS NULL AND p.detail_erased_at IS NULL
                                 AND q.next_attempt_at <= transaction_timestamp()), 0),
                    (SELECT count(*) FROM registry_internal.registry_proposal_application_jobs q
                       JOIN registry_internal.registry_proposal_state p USING(action_id,proposal_id)
                      WHERE p.state='submitted' AND p.submission_version=q.submission_version
                        AND p.blocked_reason='package-changed'
                        AND q.state IN ('queued','applying','blocked','cancelled'))",
                schema = crate::hooks::DELIVERY_SCHEMA,
                submission_claimable = crate::review_store::REVIEW_SUBMISSION_CLAIMABLE,
            ),
            &[],
        )
        .await
        .map_err(|error| database_error_class(&error))?;
    let ages = PendingQueue::ALL
        .into_iter()
        .enumerate()
        .map(|(column, queue)| Ok((queue, row.try_get::<_, f64>(column)?)))
        .collect::<Result<Vec<_>, tokio_postgres::Error>>()
        .map_err(|error| database_error_class(&error))?;
    let blocked_application_jobs = Some(
        row.try_get::<_, i64>(3)
            .map_err(|error| database_error_class(&error))?,
    );
    Ok(QueueSample {
        ages,
        blocked_application_jobs,
        timer: None,
        hook_deliveries: None,
        ingestion_runs: None,
    })
}

/// Count every outbound hook delivery by state in one bounded, read-only
/// statement. Delivered, dead-lettered, and expired rows stay until the
/// retention worker removes them, so the count is of retained deliveries.
async fn read_hook_deliveries_on_client(
    client: &impl tokio_postgres::GenericClient,
) -> Result<[i64; HOOK_DELIVERY_STATES.len()], String> {
    let row = client
        .query_one(
            &format!(
                "SELECT count(*) FILTER (WHERE state = 'pending')::bigint,
                        count(*) FILTER (WHERE state = 'leased')::bigint,
                        count(*) FILTER (WHERE state = 'delivered')::bigint,
                        count(*) FILTER (WHERE state = 'dead-lettered')::bigint,
                        count(*) FILTER (WHERE state = 'expired')::bigint
                   FROM {schema}.registry_webhook_delivery_state",
                schema = crate::hooks::DELIVERY_SCHEMA,
            ),
            &[],
        )
        .await
        .map_err(|error| database_error_class(&error))?;
    let mut counts = [0_i64; HOOK_DELIVERY_STATES.len()];
    for (column, count) in counts.iter_mut().enumerate() {
        *count = row
            .try_get::<_, i64>(column)
            .map_err(|error| database_error_class(&error))?;
    }
    Ok(counts)
}

/// Count every import run by state in one bounded, read-only statement. The
/// count spans all creators and access contexts, and reports no creator. An
/// open run whose package binding is no longer the active one counts as
/// blocked, the state its run document renders. A run with no active binding
/// to compare with counts as blocked too, so no run is dropped from the total.
async fn read_ingestion_runs_on_client(
    client: &impl tokio_postgres::GenericClient,
) -> Result<[i64; INGESTION_RUN_STATES.len()], String> {
    let row = client
        .query_one(
            "WITH effective AS (
                 SELECT CASE
                            WHEN run.status <> 'open' THEN run.status
                            WHEN run.package_revision = active.package_revision
                                 AND run.schema_fingerprint = active.schema_fingerprint
                                THEN 'open'
                            ELSE 'blocked'
                        END AS state
                   FROM registry_internal.registry_ingestion_runs AS run
                   LEFT JOIN (
                        SELECT active_package_digest AS package_revision, schema_fingerprint
                          FROM registry_internal.registry_state
                         WHERE singleton
                   ) AS active ON true
             )
             SELECT count(*) FILTER (WHERE state = 'open')::bigint,
                    count(*) FILTER (WHERE state = 'complete')::bigint,
                    count(*) FILTER (WHERE state = 'cancelled')::bigint,
                    count(*) FILTER (WHERE state = 'blocked')::bigint
               FROM effective",
            &[],
        )
        .await
        .map_err(|error| database_error_class(&error))?;
    let mut counts = [0_i64; INGESTION_RUN_STATES.len()];
    for (column, count) in counts.iter_mut().enumerate() {
        *count = row
            .try_get::<_, i64>(column)
            .map_err(|error| database_error_class(&error))?;
    }
    Ok(counts)
}

async fn read_timer_sample(
    client: &impl tokio_postgres::GenericClient,
    process_package_digest: Option<&str>,
) -> Result<TimerSample, String> {
    let row = client
        .query_one(
            "WITH requested_state(value) AS (
                 VALUES ('pending'),('leased'),('completed'),('refused'),
                        ('blocked'),('cancelled'),('superseded'),('missed')
             ), state_sample AS MATERIALIZED (
                 SELECT requested.value,count(sample.present)::bigint AS sampled_count
                   FROM requested_state AS requested
                   LEFT JOIN LATERAL (
                       SELECT 1 AS present
                         FROM registry_internal.registry_record_timer_generations AS generation
                         JOIN registry_internal.registry_record_timer_current AS current
                           ON current.occurrence_id=generation.occurrence_id
                          AND current.record_type=generation.record_type
                          AND current.record_id=generation.record_id
                          AND current.timer_id=generation.timer_id
                          AND current.binding_incarnation=generation.binding_incarnation
                          AND current.material_signature=generation.material_signature
                        WHERE generation.state=requested.value
                        LIMIT $1
                   ) AS sample ON true
                  GROUP BY requested.value
             ), requested_block(value) AS (
                 VALUES ('technical'),('configuration')
             ), block_sample AS MATERIALIZED (
                 SELECT requested.value,count(sample.present)::bigint AS sampled_count
                   FROM requested_block AS requested
                   LEFT JOIN LATERAL (
                       SELECT 1 AS present
                         FROM registry_internal.registry_record_timer_generations AS generation
                         JOIN registry_internal.registry_record_timer_current AS current
                           ON current.occurrence_id=generation.occurrence_id
                          AND current.record_type=generation.record_type
                          AND current.record_id=generation.record_id
                          AND current.timer_id=generation.timer_id
                          AND current.binding_incarnation=generation.binding_incarnation
                          AND current.material_signature=generation.material_signature
                        WHERE generation.state='blocked'
                          AND generation.block_kind=requested.value
                        LIMIT $1
                   ) AS sample ON true
                  GROUP BY requested.value
             ), sampled AS MATERIALIZED (
                 SELECT generation.occurrence_id,generation.state,generation.block_kind,
                        generation.executed_attempt_count,
                        generation.state IN ('pending','leased','blocked') AND (
                            binding.definition_revision IS NULL
                            OR binding.incarnation<>generation.binding_incarnation
                            OR binding.definition_revision<>generation.definition_revision
                            OR binding.action_revision<>generation.action_revision
                            OR binding.system_grant_revision<>generation.system_grant_revision
                        ) AS stale_revision
                   FROM registry_internal.registry_record_timer_current AS current
                   JOIN registry_internal.registry_record_timer_generations AS generation
                     ON generation.occurrence_id=current.occurrence_id
                    AND generation.record_type=current.record_type
                    AND generation.record_id=current.record_id
                    AND generation.timer_id=current.timer_id
                    AND generation.binding_incarnation=current.binding_incarnation
                    AND generation.material_signature=current.material_signature
                   LEFT JOIN registry_internal.registry_record_timer_bindings AS binding
                     ON binding.record_type=generation.record_type
                    AND binding.timer_id=generation.timer_id
                    AND binding.removed_activation_id IS NULL
                  ORDER BY generation.created_at ASC,generation.occurrence_id ASC
                  LIMIT $1
             ), bounded AS MATERIALIZED (
                 SELECT * FROM sampled LIMIT $2
             ), retained_attempts AS MATERIALIZED (
                 SELECT attempt.occurrence_id
                   FROM registry_internal.registry_record_timer_attempts AS attempt
                   JOIN bounded USING (occurrence_id)
                  ORDER BY attempt.occurrence_id,attempt.attempt_number
                  LIMIT $1
             ), status_aggregate AS (
                 SELECT
                     (SELECT count(*)::bigint FROM sampled) AS sampled_count,
                     count(*) FILTER (WHERE state='pending')::bigint AS pending,
                     count(*) FILTER (WHERE state='leased')::bigint AS leased,
                     count(*) FILTER (WHERE state='completed')::bigint AS completed,
                     count(*) FILTER (WHERE state='refused')::bigint AS refused,
                     count(*) FILTER (WHERE state='blocked')::bigint AS blocked,
                     count(*) FILTER (WHERE state='cancelled')::bigint AS cancelled,
                     count(*) FILTER (WHERE state='superseded')::bigint AS superseded,
                     count(*) FILTER (WHERE state='missed')::bigint AS missed,
                     count(*) FILTER (WHERE block_kind='technical')::bigint AS technical,
                     count(*) FILTER (WHERE block_kind='configuration')::bigint AS configuration,
                     COALESCE(sum(executed_attempt_count),0)::bigint AS executed_attempts,
                     count(*) FILTER (WHERE stale_revision)::bigint AS stale_current,
                     (SELECT count(*)::bigint FROM retained_attempts) AS retained_attempts
                   FROM bounded
             ), sampled_leases AS MATERIALIZED (
                 SELECT generation.claim_owner_id
                   FROM registry_internal.registry_record_timer_generations AS generation
                   JOIN registry_internal.registry_record_timer_current AS current
                     ON current.occurrence_id=generation.occurrence_id
                    AND current.record_type=generation.record_type
                    AND current.record_id=generation.record_id
                    AND current.timer_id=generation.timer_id
                    AND current.binding_incarnation=generation.binding_incarnation
                    AND current.material_signature=generation.material_signature
                  WHERE generation.state='leased'
                    AND generation.claim_until>clock_timestamp()
                  ORDER BY generation.claim_until ASC,generation.claim_owner_id ASC,
                           generation.occurrence_id ASC
                  LIMIT $1
             ), lease_aggregate AS (
                 SELECT count(*)::bigint AS sampled_lease_count,
                        count(DISTINCT claim_owner_id)::bigint AS owner_count
                   FROM sampled_leases
             ), due AS (
                 SELECT greatest(
                            0,
                            extract(epoch FROM (clock_timestamp()-generation.due_at))::float8
                        ) AS lag_seconds
                   FROM registry_internal.registry_record_timer_generations AS generation
                   JOIN registry_internal.registry_record_timer_current AS current
                     ON current.occurrence_id=generation.occurrence_id
                    AND current.record_type=generation.record_type
                    AND current.record_id=generation.record_id
                    AND current.timer_id=generation.timer_id
                    AND current.binding_incarnation=generation.binding_incarnation
                    AND current.material_signature=generation.material_signature
                  WHERE generation.state IN ('pending','leased')
                    AND generation.gate_open
                    AND generation.due_at<=clock_timestamp()
                    AND (generation.retry_at IS NULL OR generation.retry_at<=clock_timestamp())
                    AND (generation.not_after IS NULL OR clock_timestamp()<generation.not_after)
                  ORDER BY generation.due_at ASC,generation.occurrence_id ASC
                  LIMIT 1
             ), control AS (
                 SELECT timer.protocol_version,timer.control_state,
                        timer.bound_instance_epoch=registry.epoch AS instance_matches,
                        COALESCE(registry.active_package_digest=$3,false) AS package_matches
                   FROM registry_internal.registry_record_timer_control AS timer
                   JOIN registry_internal.registry_state AS registry ON registry.singleton
                  WHERE timer.singleton
             )
             SELECT
                 status_aggregate.*,lease_aggregate.sampled_lease_count,
                 lease_aggregate.owner_count,
                 (SELECT lag_seconds FROM due) AS lag_seconds,
                 control.protocol_version,control.control_state,control.instance_matches,
                 control.package_matches,
                 (SELECT sampled_count FROM state_sample WHERE value='pending') AS category_pending,
                 (SELECT sampled_count FROM state_sample WHERE value='leased') AS category_leased,
                 (SELECT sampled_count FROM state_sample WHERE value='completed') AS category_completed,
                 (SELECT sampled_count FROM state_sample WHERE value='refused') AS category_refused,
                 (SELECT sampled_count FROM state_sample WHERE value='blocked') AS category_blocked,
                 (SELECT sampled_count FROM state_sample WHERE value='cancelled') AS category_cancelled,
                 (SELECT sampled_count FROM state_sample WHERE value='superseded') AS category_superseded,
                 (SELECT sampled_count FROM state_sample WHERE value='missed') AS category_missed,
                 (SELECT sampled_count FROM block_sample WHERE value='technical') AS category_technical,
                 (SELECT sampled_count FROM block_sample WHERE value='configuration') AS category_configuration,
                 (SELECT bool_or(sampled_count>$2) FROM state_sample)
                    OR (SELECT bool_or(sampled_count>$2) FROM block_sample)
                    AS category_counts_truncated
               FROM status_aggregate CROSS JOIN lease_aggregate CROSS JOIN control",
            &[
                &TIMER_STATUS_SCAN_SENTINEL,
                &TIMER_STATUS_SCAN_MAXIMUM,
                &process_package_digest,
            ],
        )
        .await
        .map_err(|error| database_error_class(&error))?;
    let sampled_count = row
        .try_get::<_, i64>("sampled_count")
        .map_err(|error| database_error_class(&error))?;
    let retained_attempts = row
        .try_get::<_, i64>("retained_attempts")
        .map_err(|error| database_error_class(&error))?;
    let occurrence_counts = [
        row.try_get::<_, i64>("category_pending")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
        row.try_get::<_, i64>("category_leased")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
        row.try_get::<_, i64>("category_completed")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
        row.try_get::<_, i64>("category_refused")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
        row.try_get::<_, i64>("category_blocked")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
        row.try_get::<_, i64>("category_cancelled")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
        row.try_get::<_, i64>("category_superseded")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
        row.try_get::<_, i64>("category_missed")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
    ];
    let block_counts = [
        row.try_get::<_, i64>("category_technical")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
        row.try_get::<_, i64>("category_configuration")
            .map_err(|error| database_error_class(&error))?
            .min(TIMER_STATUS_SCAN_MAXIMUM),
    ];
    let category_counts_truncated = row
        .try_get::<_, bool>("category_counts_truncated")
        .map_err(|error| database_error_class(&error))?;
    let sampled_lease_count = row
        .try_get::<_, i64>("sampled_lease_count")
        .map_err(|error| database_error_class(&error))?;
    let observed_live_lease_owners = row
        .try_get::<_, i64>("owner_count")
        .map_err(|error| database_error_class(&error))?;
    let oldest_due_lag_seconds = row
        .try_get::<_, Option<f64>>("lag_seconds")
        .map_err(|error| database_error_class(&error))?;
    let protocol_version = row
        .try_get::<_, i32>("protocol_version")
        .map_err(|error| database_error_class(&error))?;
    let control_state = match row
        .try_get::<_, String>("control_state")
        .map_err(|error| database_error_class(&error))?
        .as_str()
    {
        "running" => "running",
        "paused" => "paused",
        "adoption-hold" => "adoption-hold",
        _ => return Err("control-state".to_owned()),
    };
    let instance_matches = row
        .try_get::<_, bool>("instance_matches")
        .map_err(|error| database_error_class(&error))?;
    let package_matches = row
        .try_get::<_, bool>("package_matches")
        .map_err(|error| database_error_class(&error))?;

    Ok(TimerSample {
        observed_live_lease_owners: observed_live_lease_owners.min(TIMER_STATUS_SCAN_MAXIMUM),
        oldest_due_lag_seconds,
        occurrence_counts,
        block_counts,
        current_executed_attempts: row
            .try_get("executed_attempts")
            .map_err(|error| database_error_class(&error))?,
        retained_attempts: retained_attempts.min(TIMER_STATUS_SCAN_MAXIMUM),
        stale_current_occurrences: row
            .try_get("stale_current")
            .map_err(|error| database_error_class(&error))?,
        control_state,
        control_compatible: protocol_version == crate::postgres::SUPPORTED_TIMER_PROTOCOL_VERSION
            && instance_matches
            && package_matches,
        counts_truncated: category_counts_truncated
            || sampled_count > TIMER_STATUS_SCAN_MAXIMUM
            || retained_attempts > TIMER_STATUS_SCAN_MAXIMUM
            || sampled_lease_count > TIMER_STATUS_SCAN_MAXIMUM,
    })
}

/// The metric and label names are fixed in this file, so a declaration the
/// exposition refuses is a defect in the source, not a runtime condition.
const DECLARATION: &str = "the metric declarations are valid";

fn declare(out: &mut Exposition, name: &str, help: &str, kind: MetricKind) {
    out.header(name, Some(help), kind).expect(DECLARATION);
}

fn sample(
    out: &mut Exposition,
    name: &str,
    labels: &[(&str, &str)],
    value: impl Into<registry_platform_metrics::Value>,
) {
    out.sample(name, labels, value).expect(DECLARATION);
}

impl HttpSeriesKey {
    fn labels(&self) -> [(&'static str, &str); 3] {
        [
            ("route", self.route.as_str()),
            ("method", self.method),
            ("status", self.status),
        ]
    }
}

/// Resolve the matched route template for metrics recording.
///
/// Only templates the router registered are reported, so the value is bounded
/// by the compiled route table: record identifiers appear as `{record_id}`
/// placeholders, never as values. An unrouted request reports a single fixed
/// label rather than its requested path.
pub(crate) fn route_template(request: &Request<Body>) -> &str {
    request
        .extensions()
        .get::<MatchedPath>()
        .map_or(UNMATCHED_ROUTE, |matched| matched.as_str())
}

/// Build the metrics application.
///
/// It is a separate application on a separate listener: the served counters
/// are operator material, and the public Registry contract does not describe
/// them. Every other path on this listener is unserved rather than delegated
/// back to the Registry routes.
pub fn metrics_app(metrics: Arc<Metrics>, posture: registry_platform_config::Posture) -> Router {
    Router::new()
        .route("/metrics", get(render_metrics))
        .fallback(metrics_route_absent)
        .method_not_allowed_fallback(metrics_route_absent)
        .with_state(metrics)
        .layer(registry_platform_httpsec::posture_mark(posture))
}

async fn render_metrics(State(metrics): State<Arc<Metrics>>) -> Response {
    let queue_ages = metrics.sample_queues().await;
    let mut response = (StatusCode::OK, metrics.render(queue_ages.as_ref())).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(METRICS_MEDIA_TYPE));
    response
}

async fn metrics_route_absent() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;
    use axum::middleware::Next;
    use std::collections::BTreeSet;
    use tower::util::ServiceExt;

    #[test]
    fn the_refusal_counter_declares_every_check_and_publishes_it_at_zero() {
        let rendered = Metrics::default().render(None);
        let declared = || FailedCheck::shared().chain([FailedCheck::Membership]);
        for check in declared() {
            assert!(
                rendered.contains(&format!(
                    "breg_request_refusals_total{{check=\"{}\"}} 0\n",
                    check.as_str()
                )),
                "{} is declared",
                check.as_str()
            );
        }
        let recorder = new_refusal_recorder();
        for check in declared() {
            let _ = recorder.record(check);
            assert_eq!(recorder.counter().get(&[check.as_str()]), Some(1));
        }
    }

    #[test]
    fn duration_buckets_are_cumulative_and_carry_an_infinite_bound() {
        let metrics = Metrics::default();
        metrics.record_http("/health", "GET", "success", Duration::from_millis(30));
        let rendered = metrics.render(None);
        assert!(rendered.contains("le=\"0.025\"} 0\n"));
        assert!(rendered.contains("le=\"0.05\"} 1\n"));
        assert!(rendered.contains("le=\"+Inf\"} 1\n"));
        assert!(rendered.contains(
            "breg_http_request_duration_seconds_count{route=\"/health\",method=\"GET\",status=\"success\"} 1\n"
        ));
    }

    #[test]
    fn series_labels_stay_bounded_by_the_closed_route_and_method_sets() {
        // One fixed unmatched label regardless of how exotic the requested
        // path was, and one series per distinct registered template.
        let metrics = Metrics::default();
        metrics.record_http(
            UNMATCHED_ROUTE,
            "OTHER",
            "client-error",
            Duration::from_millis(1),
        );
        metrics.record_http(
            UNMATCHED_ROUTE,
            "OTHER",
            "client-error",
            Duration::from_millis(2),
        );
        let rendered = metrics.render(None);
        assert_eq!(
            rendered
                .matches("breg_http_requests_total{route=\"unmatched\"")
                .count(),
            1,
            "unrouted requests collapse onto one series"
        );
    }

    #[test]
    fn pool_gauges_are_four_fixed_state_series() {
        let metrics = Metrics::default();
        metrics.record_http("/v1/records", "GET", "success", Duration::from_millis(1));
        let rendered = metrics.render(None);
        for state in ["maximum-size", "size", "available", "waiting"] {
            assert_eq!(
                rendered
                    .matches(&format!("breg_pool_connections{{state=\"{state}\"}}"))
                    .count(),
                1,
                "one {state} gauge regardless of request series"
            );
        }
        assert!(
            !rendered.contains("breg_pool_connections{route="),
            "pool gauges carry no route label"
        );
    }

    #[test]
    fn worker_last_success_age_is_absent_until_the_worker_first_succeeds() {
        let review = Arc::new(LastSuccess::default());
        let hook = Arc::new(LastSuccess::default());
        let metrics = Metrics::default()
            .with_worker_progress(ProgressWorker::Review, Arc::clone(&review))
            .with_worker_progress(ProgressWorker::Hook, Arc::clone(&hook));
        let rendered = metrics.render(None);
        assert!(rendered.contains("# TYPE breg_worker_last_success_age_seconds gauge\n"));
        assert!(
            !rendered.contains("breg_worker_last_success_age_seconds{"),
            "a worker that never succeeded has no age:\n{rendered}"
        );

        review.record();
        let rendered = metrics.render(None);
        let ages = rendered
            .lines()
            .filter_map(|line| line.strip_prefix("breg_worker_last_success_age_seconds{"))
            .collect::<Vec<_>>();
        assert_eq!(ages.len(), 1, "only the worker that succeeded:\n{rendered}");
        let age = ages[0]
            .strip_prefix("worker=\"review\"} ")
            .expect("the review worker carries its closed label")
            .parse::<f64>()
            .expect("the age is a number of seconds");
        assert!(
            (0.0..60.0).contains(&age),
            "a fresh success is young: {age}"
        );
    }

    #[test]
    fn every_progress_worker_carries_a_distinct_kebab_case_label() {
        let labels: Vec<&str> = ProgressWorker::ALL
            .into_iter()
            .map(ProgressWorker::label)
            .collect();
        let unique: BTreeSet<&str> = labels.iter().copied().collect();
        assert_eq!(unique.len(), labels.len(), "labels are distinct");
        for label in labels {
            assert!(
                label
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character == '-'),
                "{label} is a fixed kebab-case token"
            );
        }
    }

    #[test]
    fn queue_ages_are_published_only_for_a_sampled_scrape() {
        let metrics = Metrics::default();
        let unsampled = metrics.render(None);
        assert!(unsampled.contains("# TYPE breg_queue_oldest_pending_age_seconds gauge\n"));
        assert!(
            !unsampled.contains("breg_queue_oldest_pending_age_seconds{"),
            "an unsampled scrape publishes no queue age:\n{unsampled}"
        );

        assert!(!unsampled.contains("breg_proposal_application_blocked_jobs 0\n"));
        let sampled = metrics.render(Some(&QueueSample {
            ages: vec![
                (PendingQueue::HookDelivery, 0.0),
                (PendingQueue::ReviewSubmission, 90.5),
                (PendingQueue::ReviewApplication, 0.0),
            ],
            blocked_application_jobs: Some(2),
            timer: None,
            hook_deliveries: None,
            ingestion_runs: None,
        }));
        assert!(sampled.contains("breg_proposal_application_blocked_jobs 2\n"));
        for expected in [
            "breg_queue_oldest_pending_age_seconds{queue=\"hook-delivery\"} 0\n",
            "breg_queue_oldest_pending_age_seconds{queue=\"review-submission\"} 90.5\n",
            "breg_queue_oldest_pending_age_seconds{queue=\"review-application\"} 0\n",
        ] {
            assert!(sampled.contains(expected), "{expected} in:\n{sampled}");
        }
    }

    #[test]
    fn hook_delivery_and_ingestion_run_counts_are_published_only_when_sampled() {
        let metrics = Metrics::default();
        let unsampled = metrics.render(None);
        assert!(unsampled.contains("# TYPE breg_hook_deliveries gauge\n"));
        assert!(unsampled.contains("# TYPE breg_ingestion_runs gauge\n"));
        assert!(
            !unsampled.contains("breg_hook_deliveries{")
                && !unsampled.contains("breg_ingestion_runs{"),
            "an unsampled scrape publishes no count, not a zero:\n{unsampled}"
        );

        let sampled = metrics.render(Some(&QueueSample {
            ages: Vec::new(),
            blocked_application_jobs: Some(0),
            timer: None,
            hook_deliveries: Some([1, 2, 3, 4, 5]),
            ingestion_runs: Some([6, 7, 8, 9]),
        }));
        for expected in [
            "breg_hook_deliveries{state=\"pending\"} 1\n",
            "breg_hook_deliveries{state=\"leased\"} 2\n",
            "breg_hook_deliveries{state=\"delivered\"} 3\n",
            "breg_hook_deliveries{state=\"dead-lettered\"} 4\n",
            "breg_hook_deliveries{state=\"expired\"} 5\n",
            "breg_ingestion_runs{state=\"open\"} 6\n",
            "breg_ingestion_runs{state=\"complete\"} 7\n",
            "breg_ingestion_runs{state=\"cancelled\"} 8\n",
            "breg_ingestion_runs{state=\"blocked\"} 9\n",
        ] {
            assert!(sampled.contains(expected), "{expected} in:\n{sampled}");
        }
    }

    #[test]
    fn sample_failures_are_counted_by_closed_sample_label() {
        let metrics = Metrics::default();
        metrics.note_sample_failure(SampleKind::HookDelivery);
        metrics.note_sample_failure(SampleKind::HookDelivery);
        metrics.note_sample_failure(SampleKind::IngestionRun);
        let rendered = metrics.render(None);
        assert!(rendered.contains("# TYPE breg_metrics_sample_failures_total counter\n"));
        for expected in [
            "breg_metrics_sample_failures_total{sample=\"queue\"} 0\n",
            "breg_metrics_sample_failures_total{sample=\"record-timer\"} 0\n",
            "breg_metrics_sample_failures_total{sample=\"hook-delivery\"} 2\n",
            "breg_metrics_sample_failures_total{sample=\"ingestion-run\"} 1\n",
        ] {
            assert!(rendered.contains(expected), "{expected} in:\n{rendered}");
        }
    }

    #[test]
    fn timer_metrics_use_closed_labels_and_distinguish_observation_from_census() {
        let metrics = Metrics::default();
        let rendered = metrics.render(Some(&QueueSample {
            ages: Vec::new(),
            blocked_application_jobs: Some(0),
            timer: Some(TimerSample {
                observed_live_lease_owners: 2,
                oldest_due_lag_seconds: Some(12.5),
                occurrence_counts: [1, 2, 3, 4, 2, 5, 6, 7],
                block_counts: [1, 1],
                current_executed_attempts: 8,
                retained_attempts: 7,
                stale_current_occurrences: 1,
                control_state: "paused",
                control_compatible: true,
                counts_truncated: false,
            }),
            hook_deliveries: None,
            ingestion_runs: None,
        }));
        for expected in [
            "# HELP breg_record_timer_observed_live_lease_owners Distinct observed current live lease owners, not a census of running replicas.\n",
            "breg_record_timer_observed_live_lease_owners 2\n",
            "breg_record_timer_oldest_due_lag_seconds 12.5\n",
            "breg_record_timer_current_occurrences{state=\"blocked\",block_kind=\"technical\"} 1\n",
            "breg_record_timer_current_occurrences{state=\"blocked\",block_kind=\"configuration\"} 1\n",
            "breg_record_timer_current_executed_attempts 8\n",
            "breg_record_timer_retained_attempts 7\n",
            "breg_record_timer_stale_current_occurrences 1\n",
            "breg_record_timer_control_compatible{state=\"paused\"} 1\n",
            "breg_record_timer_counts_truncated 0\n",
        ] {
            assert!(rendered.contains(expected), "{expected} in:\n{rendered}");
        }
        for forbidden in ["claim_owner", "occurrence_id", "active_replicas"] {
            assert!(
                !rendered.contains(forbidden),
                "timer metric contract disclosed or mislabeled {forbidden}:\n{rendered}"
            );
        }
    }

    #[test]
    fn the_active_package_digest_is_published_once_as_an_info_series() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let unset = Metrics::default().render(None);
        assert!(unset.contains("# TYPE breg_active_package_info gauge\n"));
        assert!(
            !unset.contains("breg_active_package_info{"),
            "a registry with no verified package publishes no digest:\n{unset}"
        );

        let rendered = Metrics::default().with_active_package(&digest).render(None);
        let samples = rendered
            .lines()
            .filter(|line| line.starts_with("breg_active_package_info{"))
            .collect::<Vec<_>>();
        assert_eq!(
            samples,
            [format!(
                "breg_active_package_info{{package_digest=\"{digest}\"}} 1"
            )],
            "one sample carrying the verified digest:\n{rendered}"
        );
    }

    /// A registry with a fixed history: series across every status class, the
    /// unmatched route, a duration beyond the last bucket, a worker that has
    /// not yet succeeded, and the active package.
    fn golden_registry() -> Metrics {
        let metrics = Metrics::default()
            .with_worker_progress(ProgressWorker::Hook, Arc::new(LastSuccess::default()))
            .with_active_package(&format!("sha256:{}", "ab".repeat(32)));
        for (route, method, status, millis) in [
            ("/v1/records/{record_id}", "GET", "success", 30),
            ("/v1/records/{record_id}", "GET", "success", 4),
            ("/v1/records/{record_id}", "GET", "client-error", 1_000),
            ("/v1/records", "POST", "success", 7_300),
            ("/v1/records", "POST", "server-error", 250),
            (UNMATCHED_ROUTE, "OTHER", "client-error", 1),
        ] {
            metrics.record_http(route, method, status, Duration::from_millis(millis));
        }
        metrics
    }

    /// A scrape that waits behind another one gets its whole budget once it
    /// holds the sampling lock, so contention between scrapers never spends
    /// the budget of the database reads.
    #[tokio::test]
    async fn a_scrape_that_waited_for_the_sampling_lock_still_has_its_whole_budget() {
        let metrics = Arc::new(golden_registry());
        let (held, release) = tokio::sync::oneshot::channel::<()>();
        let first = {
            let metrics = Arc::clone(&metrics);
            tokio::spawn(async move {
                metrics
                    .with_scrape_deadline(|_| async move {
                        let _ = held.send(());
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    })
                    .await;
            })
        };
        release.await.expect("the first scrape holds the lock");
        let remaining = metrics
            .with_scrape_deadline(|deadline| async move { deadline.remaining_at(Instant::now()) })
            .await;
        first.await.expect("the first scrape finishes");
        assert!(
            remaining > Duration::from_millis(4_900),
            "the second scrape's deadline starts after its wait: {remaining:?}"
        );
    }

    #[test]
    fn an_unsampled_queue_publishes_nothing_a_failed_read_could_zero() {
        let metrics = golden_registry();
        assert_eq!(
            metrics.render(Some(&QueueSample::unsampled())),
            metrics.render(None)
        );
    }

    fn golden_queue_sample() -> QueueSample {
        QueueSample {
            ages: vec![
                (PendingQueue::HookDelivery, 0.0),
                (PendingQueue::ReviewSubmission, 90.5),
                (PendingQueue::ReviewApplication, 12.25),
            ],
            blocked_application_jobs: Some(2),
            timer: Some(TimerSample {
                observed_live_lease_owners: 2,
                oldest_due_lag_seconds: Some(12.5),
                occurrence_counts: [1, 2, 3, 4, 2, 5, 6, 7],
                block_counts: [1, 1],
                current_executed_attempts: 8,
                retained_attempts: 7,
                stale_current_occurrences: 1,
                control_state: "paused",
                control_compatible: true,
                counts_truncated: false,
            }),
            hook_deliveries: Some([3, 1, 40, 2, 5]),
            ingestion_runs: Some([4, 6, 1, 2]),
        }
    }

    #[test]
    fn the_unsampled_scrape_is_byte_stable() {
        assert_eq!(
            golden_registry().render(None),
            include_str!("../tests/golden/metrics-scrape-unsampled.txt")
        );
    }

    #[test]
    fn the_sampled_scrape_is_byte_stable() {
        assert_eq!(
            golden_registry().render(Some(&golden_queue_sample())),
            include_str!("../tests/golden/metrics-scrape-sampled.txt")
        );
    }

    #[test]
    fn every_pending_queue_carries_a_distinct_kebab_case_label() {
        let labels: Vec<&str> = PendingQueue::ALL
            .into_iter()
            .map(PendingQueue::label)
            .collect();
        let unique: BTreeSet<&str> = labels.iter().copied().collect();
        assert_eq!(unique.len(), labels.len(), "labels are distinct");
        for label in labels {
            assert!(
                label
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character == '-'),
                "{label} is a fixed kebab-case token"
            );
        }
    }

    #[tokio::test]
    async fn metrics_marks_every_development_response() {
        use registry_platform_config::Posture;

        for posture in [Posture::Production, Posture::Development] {
            for path in ["/metrics", "/unknown"] {
                let response = metrics_app(Arc::new(Metrics::default()), posture)
                    .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(
                    response
                        .headers()
                        .get("registry-posture")
                        .map(|value| value.to_str().unwrap()),
                    (posture == Posture::Development).then_some("development"),
                );
            }
        }
    }

    #[tokio::test]
    async fn metrics_app_serves_prometheus_text_and_refuses_other_paths() {
        let metrics = Arc::new(Metrics::default());
        metrics.record_http("/health", "GET", "success", Duration::from_millis(5));
        let app = metrics_app(
            Arc::clone(&metrics),
            registry_platform_config::Posture::Production,
        );

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .expect("metrics request builds"),
            )
            .await
            .expect("metrics request responds");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], METRICS_MEDIA_TYPE,);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("metrics body reads");
        let body = std::str::from_utf8(&body).expect("metrics body is UTF-8");
        assert!(body.contains("# TYPE breg_http_requests_total counter\n"));
        assert!(body.contains("# TYPE breg_pool_connections gauge\n"));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/metrics")
                    .body(Body::empty())
                    .expect("metrics post builds"),
            )
            .await
            .expect("metrics post responds");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/records")
                    .body(Body::empty())
                    .expect("absent path builds"),
            )
            .await
            .expect("absent path responds");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// Drive a real router so the label comes from the mechanism production
    /// uses: the path pattern the router matched, never the requested values.
    #[tokio::test]
    async fn route_template_reports_the_registered_pattern_not_the_request_values() {
        async fn tag_route(request: Request<Body>, next: Next) -> Response {
            let template = route_template(&request).to_owned();
            let mut response = next.run(request).await;
            if let Ok(value) = HeaderValue::from_str(&template) {
                response.headers_mut().insert("x-route-template", value);
            }
            response
        }
        let app = Router::new()
            .route(
                "/v1/records/establishments/{record_id}",
                get(|| async { "record" }),
            )
            .layer(axum::middleware::from_fn(tag_route));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/records/establishments/2f0f6aa9-1cde-4b0e-b5a4-38d7f33f6b11")
                    .body(Body::empty())
                    .expect("record request builds"),
            )
            .await
            .expect("record request responds");
        assert_eq!(
            response.headers()["x-route-template"],
            "/v1/records/establishments/{record_id}",
            "the record identifier in the URI never reaches the label"
        );

        // An unrouted path carries no matched pattern, so the fixed
        // unmatched marker is reported instead of the requested path.
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/records/establishments/not/a/uuid/extra")
                    .body(Body::empty())
                    .expect("unrouted request builds"),
            )
            .await
            .expect("unrouted request responds");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers()["x-route-template"], UNMATCHED_ROUTE);
    }

    #[test]
    fn sample_transaction_sql_uses_read_committed_read_only_and_bounded_timeout_refresh() {
        assert_eq!(
            begin_sample_sql(4_950),
            "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY; SET LOCAL statement_timeout = '4950ms'"
        );
        assert_eq!(
            refresh_statement_timeout_sql(3_200),
            "SET LOCAL statement_timeout = '3200ms'"
        );
        assert!(!should_refresh_statement_timeout(5_000, 4_960));
        assert!(should_refresh_statement_timeout(5_000, 4_950));
        assert!(should_refresh_statement_timeout(5_000, 1));
    }
}
