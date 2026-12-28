// SPDX-License-Identifier: Apache-2.0

//! The job host's PostgreSQL suite: the item table's no-payload
//! invariant, the lease, and every pass edge the seven steps carry. Every test runs in its
//! own schema inside the database named by `ADAPTER_TEST_DATABASE_URL`,
//! which must use a numeric loopback host;
//! a test binary that passes because its database URL is absent is not
//! database verification, so the variable is required: without it every
//! test in this file fails on the spot.
#![cfg(feature = "postgres-test")]

use registry_platform_config::Posture::Production;
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::process::{Child, Command, Output, Stdio};
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use registry_adapter_core::{AdapterJob, JobIdentity};
use registry_adapter_engine::job::compile_job;
use registry_adapter_job::destination::{
    DeliverableItem, DeliveryFamily, DeliveryIdentity, HandOffOutcome, JobDestination,
    NullDestination,
};
use registry_adapter_job::pass::{run_pass, PassOptions, StopReason};
use registry_adapter_job::store::{self, ItemStatus};
use registry_adapter_job::trigger::{self, JobState};
use serde_json::{json, Value};
use tokio_postgres::{Config as PgConfig, NoTls};

#[path = "support/fixture_receiver.rs"]
mod fixture_receiver;
#[path = "support/job_fixture.rs"]
mod job_fixture;
#[path = "support/reviewed.rs"]
mod reviewed;

use fixture_receiver::{FixtureReceiver, Scripted};
use job_fixture::{reply_page, reply_page_end, JobFixture};

static NEXT_SCHEMA: AtomicU32 = AtomicU32::new(0);

const SOURCE_SECRET_MARKER: &str = "never-projected";

/// One isolated schema, the pooled client that reaches it, and the
/// scoped URL the `adapter-job` binary connects with.
struct Isolated {
    pool: Pool,
    url: String,
}

async fn connect(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls)
        .await
        .expect("connect the adapter job test database");
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            panic!("the adapter job test connection failed: {error}");
        }
    });
    client
}

/// An isolated schema with the job store migrated.
async fn isolated() -> Isolated {
    let isolated = unmigrated().await;
    let mut client = isolated.pool.get().await.expect("a pooled client");
    store::migrate(&mut client)
        .await
        .expect("the job store migration applies");
    drop(client);
    isolated
}

/// An isolated schema no migration has touched.
async fn unmigrated() -> Isolated {
    let base = job_fixture::test_database_url();
    let serial = NEXT_SCHEMA.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the test clock is after the Unix epoch")
        .as_nanos();
    let schema = format!("adapter_job_{nanos}_{serial}");
    let admin = connect(&base).await;
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .expect("create an isolated adapter job schema");
    drop(admin);
    let separator = if base.contains('?') { '&' } else { '?' };
    let url = format!("{base}{separator}options=-csearch_path%3D{schema}");
    let mut scoped = PgConfig::from_str(&url).expect("parse the scoped adapter job URL");
    scoped.ssl_mode(tokio_postgres::config::SslMode::Disable);
    let manager = Manager::from_config(
        scoped,
        NoTls,
        ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        },
    );
    let pool = Pool::builder(manager)
        .max_size(2)
        .build()
        .expect("build the scoped adapter job pool");
    Isolated { pool, url }
}

/// Run the `adapter-job` binary against the isolated schema: the
/// fixture runtime config's store reads its URL from `JOB_TEST_DB`. The
/// run blocks on a worker thread, so the test runtime stays free to
/// serve the fixture's loopback double.
async fn run_job(url: &str, args: Vec<std::ffi::OsString>) -> std::process::Output {
    let url = url.to_string();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_adapter-job"))
            .env("JOB_TEST_DB", url)
            .args(args)
            .output()
            .expect("run adapter-job")
    })
    .await
    .expect("the adapter-job run joins")
}

/// Run the job binary with named ambient variables removed. Bootstrap
/// coverage uses this to prove that source and destination references are
/// parsed but not resolved by the store-only command.
async fn run_job_without_env(
    url: &str,
    args: Vec<std::ffi::OsString>,
    removed: &[&str],
) -> std::process::Output {
    let url = url.to_string();
    let removed = removed
        .iter()
        .map(|name| name.to_string())
        .collect::<Vec<_>>();
    tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_adapter-job"));
        command.env("JOB_TEST_DB", url).args(args);
        for name in removed {
            command.env_remove(name);
        }
        command.output().expect("run adapter-job")
    })
    .await
    .expect("the adapter-job run joins")
}

/// A child whose failure path cannot leave the interval loop running.
/// Successful tests consume the child through `output`; every earlier
/// return or panic kills and waits for it here.
struct ManagedChild {
    child: Option<Child>,
    stderr: Arc<Mutex<Vec<u8>>>,
    stderr_reader: Option<std::thread::JoinHandle<()>>,
}

impl ManagedChild {
    fn spawn(url: &str, args: Vec<std::ffi::OsString>) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_adapter-job"))
            .env("JOB_TEST_DB", url)
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn adapter-job interval loop");
        let mut pipe = child.stderr.take().expect("capture adapter-job stderr");
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let written = Arc::clone(&stderr);
        let stderr_reader = std::thread::spawn(move || {
            use std::io::Read as _;

            let mut chunk = [0_u8; 1024];
            loop {
                let read = pipe.read(&mut chunk).expect("read adapter-job stderr");
                if read == 0 {
                    return;
                }
                written
                    .lock()
                    .expect("the captured stderr")
                    .extend_from_slice(&chunk[..read]);
            }
        });
        Self {
            child: Some(child),
            stderr,
            stderr_reader: Some(stderr_reader),
        }
    }

    fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().expect("the captured stderr")).into_owned()
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child
            .as_mut()
            .expect("the managed child is present")
            .try_wait()
            .expect("poll adapter-job interval loop")
    }

    fn interrupt(&mut self) {
        self.signal("-INT");
    }

    /// The signal systemd, Docker and Kubernetes send to stop a service.
    fn terminate(&mut self) {
        self.signal("-TERM");
    }

    fn signal(&mut self, flag: &str) {
        let pid = self
            .child
            .as_ref()
            .expect("the managed child is present")
            .id()
            .to_string();
        let signal = Command::new("kill")
            .args([flag, pid.as_str()])
            .output()
            .expect("send a signal to adapter-job interval loop");
        assert!(
            signal.status.success(),
            "sending {flag} failed: {}",
            String::from_utf8_lossy(&signal.stderr)
        );
    }

    fn output(&mut self) -> Output {
        let mut output = self
            .child
            .take()
            .expect("the managed child is present")
            .wait_with_output()
            .expect("collect adapter-job interval loop output");
        self.stderr_reader
            .take()
            .expect("the stderr reader is present")
            .join()
            .expect("join the stderr reader");
        output.stderr = self.stderr.lock().expect("the captured stderr").clone();
        output
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        match child.try_wait() {
            Ok(Some(_)) => {}
            Ok(None) => {
                if let Err(error) = child.kill() {
                    eprintln!("failed to kill adapter-job test child: {error}");
                }
            }
            Err(error) => eprintln!("failed to poll adapter-job test child: {error}"),
        }
        if let Err(error) = child.wait() {
            eprintln!("failed to wait for adapter-job test child: {error}");
        }
    }
}

/// Wait generously for one pass to persist after `after`, while still
/// failing early if the real child exits. The assertions use persisted
/// scheduler state, not an in-process trigger simulation.
async fn wait_for_persisted_pass(
    child: &mut ManagedChild,
    pool: &Pool,
    after: Option<SystemTime>,
) -> SystemTime {
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            if let Some(status) = child.try_wait() {
                panic!(
                    "adapter-job exited before the expected pass persisted: {status}: {}",
                    child.stderr_text()
                );
            }
            let persisted = state(pool, "case-daily").await.last_pass_at;
            if let Some(persisted) = persisted {
                if after.is_none_or(|prior| persisted > prior) {
                    return persisted;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("adapter-job persisted the scheduled pass within 45 seconds")
}

async fn wait_for_clean_exit(child: &mut ManagedChild) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if child.try_wait().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("adapter-job exits promptly after the stop signal");
}

fn set_acceptance_interval(fixture: &JobFixture) {
    let authored = std::fs::read_to_string(&fixture.job).expect("read the fixture job");
    let scheduled = authored.replace(
        "    delayMilliseconds: 60000",
        "    delayMilliseconds: 3000\n    initialDelayMilliseconds: 1000",
    );
    assert_ne!(scheduled, authored, "the fixture interval was replaced");
    std::fs::write(&fixture.job, scheduled).expect("write the acceptance interval");
}

fn fixture_pass_args(fixture: &JobFixture, receiver: &FixtureReceiver) -> Vec<std::ffi::OsString> {
    let mut args = job_args("pass", fixture, &["--fixture"]);
    args.push("--fixture-url".into());
    args.push(receiver.url.clone().into());
    args
}

fn assert_value_free_output(label: &str, output: &Output) {
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(
            !text.contains(SOURCE_SECRET_MARKER)
                && !text.contains("\"answers\"")
                && !text.contains("\"age\"")
                && !text.contains("\"045\""),
            "{label} exposed a source-only canary"
        );
    }
    job_fixture::assert_posture_logs(&output.stderr, label, None);
}

/// A destination whose answers the test scripts, and whose deliveries
/// the test inspects.
#[derive(Clone, Default)]
struct ScriptedDestination {
    outcomes: Arc<Mutex<VecDeque<HandOffOutcome>>>,
    delivered: Arc<Mutex<Vec<DeliverableItem>>>,
}

impl ScriptedDestination {
    fn script(outcomes: Vec<HandOffOutcome>) -> Self {
        Self {
            outcomes: Arc::new(Mutex::new(outcomes.into_iter().collect())),
            delivered: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn delivered(&self) -> Vec<DeliverableItem> {
        self.delivered
            .lock()
            .expect("the delivery record lock")
            .clone()
    }
}

impl JobDestination for ScriptedDestination {
    fn deliver<'a>(
        &'a self,
        _job: &'a JobIdentity,
        item: &'a DeliverableItem,
    ) -> Pin<Box<dyn Future<Output = HandOffOutcome> + Send + 'a>> {
        Box::pin(async move {
            self.delivered
                .lock()
                .expect("the delivery record lock")
                .push(item.clone());
            self.outcomes
                .lock()
                .expect("the script lock")
                .pop_front()
                .unwrap_or_else(|| panic!("the test scripted an answer for every delivery"))
        })
    }
}

#[derive(Clone)]
struct IdentifiedDestination {
    family: DeliveryFamily,
    identity: [u8; 32],
    canonical_body: Result<[u8; 32], ()>,
    scripted: ScriptedDestination,
}

impl IdentifiedDestination {
    fn script(identity: [u8; 32], outcomes: Vec<HandOffOutcome>) -> Self {
        Self::script_for(DeliveryFamily::Coordinator, identity, outcomes)
    }

    fn script_for(
        family: DeliveryFamily,
        identity: [u8; 32],
        outcomes: Vec<HandOffOutcome>,
    ) -> Self {
        Self {
            family,
            identity,
            canonical_body: Ok([0x33; 32]),
            scripted: ScriptedDestination::script(outcomes),
        }
    }

    fn delivered(&self) -> Vec<DeliverableItem> {
        self.scripted.delivered()
    }
}

impl JobDestination for IdentifiedDestination {
    fn delivery_identity(
        &self,
        _job: &JobIdentity,
        _item: &DeliverableItem,
    ) -> Option<DeliveryIdentity> {
        Some(DeliveryIdentity {
            family: self.family,
            receiver: self.identity,
            canonical_body: self.canonical_body,
        })
    }

    fn deliver<'a>(
        &'a self,
        job: &'a JobIdentity,
        item: &'a DeliverableItem,
    ) -> Pin<Box<dyn Future<Output = HandOffOutcome> + Send + 'a>> {
        self.scripted.deliver(job, item)
    }
}

/// A destination with direct BReg's revision guard (`direct_breg.rs`): an
/// item marked as possibly admitted freezes no identity and is held as a
/// revised item without a write; every other hand-off is a BReg write the
/// script answers.
#[derive(Clone)]
struct BregShapedDestination {
    scripted: ScriptedDestination,
}

impl BregShapedDestination {
    fn script(outcomes: Vec<HandOffOutcome>) -> Self {
        Self {
            scripted: ScriptedDestination::script(outcomes),
        }
    }

    /// The hand-offs that reached BReg as writes.
    fn writes(&self) -> Vec<DeliverableItem> {
        self.scripted.delivered()
    }
}

impl JobDestination for BregShapedDestination {
    fn delivery_identity(
        &self,
        _job: &JobIdentity,
        item: &DeliverableItem,
    ) -> Option<DeliveryIdentity> {
        if item.admitted_before {
            return None;
        }
        Some(DeliveryIdentity {
            family: DeliveryFamily::Breg,
            receiver: [0x11; 32],
            canonical_body: Ok([0x33; 32]),
        })
    }

    fn deliver<'a>(
        &'a self,
        job: &'a JobIdentity,
        item: &'a DeliverableItem,
    ) -> Pin<Box<dyn Future<Output = HandOffOutcome> + Send + 'a>> {
        if item.admitted_before {
            return Box::pin(async move {
                HandOffOutcome::Held {
                    code: "adapter.job.revised-item".to_string(),
                    run_id: item.prior_run_id.clone(),
                }
            });
        }
        self.scripted.deliver(job, item)
    }
}

fn acknowledged(run_id: &str) -> HandOffOutcome {
    HandOffOutcome::Acknowledged {
        run_id: Some(run_id.to_string()),
    }
}

fn refused(code: &str) -> HandOffOutcome {
    HandOffOutcome::Refused {
        code: code.to_string(),
    }
}

fn held(code: &str, run_id: Option<&str>) -> HandOffOutcome {
    HandOffOutcome::Held {
        code: code.to_string(),
        run_id: run_id.map(str::to_string),
    }
}

/// The pass options of these tests, a refusal limit small enough to
/// reach inside a two-item page.
fn options(refusal_limit: u32) -> PassOptions {
    PassOptions {
        refusal_limit,
        ..PassOptions::default()
    }
}

/// The fixture of these tests: the two-item page over the loopback
/// double, and the isolated schema's pool.
async fn pass_fixture() -> (JobFixture, Pool) {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![
            (200, reply_page()),
            (200, reply_page()),
            (200, reply_page()),
        ],
        job_fixture::Edits::Ordered,
    )
    .await;
    let isolated = isolated().await;
    (fixture, isolated.pool)
}

async fn compile(fixture: &JobFixture) -> registry_adapter_engine::job::JobProgram {
    compile_job(&fixture.pack, &fixture.job, &fixture.runtime).expect("the job compiles")
}

async fn state(pool: &Pool, job_id: &str) -> store::JobStateRow {
    let client = pool.get().await.expect("a pooled client");
    store::read_state(&client, job_id)
        .await
        .expect("the state row reads")
        .unwrap_or_default()
}

async fn item(pool: &Pool, key: &str) -> Option<store::ItemRecord> {
    let client = pool.get().await.expect("a pooled client");
    store::inspect_item(&client, "case-daily", key)
        .await
        .expect("the item row reads")
}

/// The item count read waits on a lock the test holds. The server cancels it
/// when the scrape deadline passes, so no session is left waiting, the gauge
/// is omitted, and the failure is counted once however many scrapes follow.
#[tokio::test]
async fn an_item_count_read_stuck_on_a_lock_is_cancelled_on_the_server_and_counted_once() {
    use registry_adapter_job::metrics::{render_scrape, JobMetrics, SampleCache};
    use registry_platform_metrics::ScrapeDeadline;
    let isolated = isolated().await;
    let holder = isolated.pool.get().await.expect("a lock holder");
    holder
        .batch_execute("BEGIN; LOCK TABLE adapter_job_items IN ACCESS EXCLUSIVE MODE;")
        .await
        .expect("lock the item table");
    let metrics = JobMetrics::default();
    let samples = SampleCache::new(std::time::Duration::from_secs(60));
    let short = || {
        ScrapeDeadline::with_budget(
            std::time::Instant::now(),
            std::time::Duration::from_millis(600),
        )
    };
    let started = std::time::Instant::now();
    let text = render_scrape(&metrics, &isolated.pool, "job-a", &samples, short).await;
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
    let observer = connect(&isolated.url).await;
    let mut waiting = i64::MAX;
    for _ in 0..400 {
        waiting = observer
            .query_one(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE wait_event_type = 'Lock' AND query LIKE '%SELECT status, count(*) FROM adapter_job_items%' \
                   AND pid <> pg_backend_pid()",
                &[],
            )
            .await
            .expect("count waiting sessions")
            .get(0);
        if waiting == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    holder.batch_execute("ROLLBACK").await.expect("release");
    assert_eq!(waiting, 0, "the server cancelled the read");
    assert!(!text.contains("adapter_job_items{"), "{text}");
    assert!(
        text.contains("adapter_job_gauge_sample_failures_total 1"),
        "{text}"
    );
    let again = render_scrape(&metrics, &isolated.pool, "job-a", &samples, short).await;
    assert!(
        again.contains("adapter_job_gauge_sample_failures_total 1"),
        "a scrape served from the cache does not count again: {again}"
    );
    let spent = ScrapeDeadline::with_budget(std::time::Instant::now(), std::time::Duration::ZERO);
    assert_eq!(
        registry_adapter_job::metrics::sample_items(&isolated.pool, "job-a", spent).await,
        Err("no-time-left".to_owned())
    );
}

/// A scrape that starts with the budget spent fails as `no-time-left`
/// without taking a connection, not as a `timeout` after one.
#[tokio::test]
async fn an_item_count_scrape_with_no_time_left_fails_as_no_time_left() {
    use registry_adapter_job::metrics::{render_scrape, JobMetrics, SampleCache};
    use registry_platform_metrics::ScrapeDeadline;
    use tracing::instrument::WithSubscriber as _;
    let isolated = isolated().await;
    let metrics = JobMetrics::default();
    let samples = SampleCache::new(std::time::Duration::from_secs(60));
    let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
    let spent =
        || ScrapeDeadline::with_budget(std::time::Instant::now(), std::time::Duration::ZERO);
    let text = render_scrape(&metrics, &isolated.pool, "job-a", &samples, spent)
        .with_subscriber(logs.subscriber_with_max_level(tracing::Level::ERROR))
        .await;
    assert!(!text.contains("adapter_job_items{"), "{text}");
    assert!(
        text.contains("adapter_job_gauge_sample_failures_total 1"),
        "{text}"
    );
    let logged = logs.text();
    assert!(logged.contains("no-time-left"), "{logged}");
    assert!(!logged.contains("\"timeout\""), "{logged}");
}

/// The invariant the table's shape carries: no column can hold a JSON
/// item body, and the column set is exactly the identity-and-progress
/// set of the item contract.
#[tokio::test]
async fn the_item_table_holds_no_column_that_can_carry_a_payload() {
    let isolated = isolated().await;
    let client = isolated.pool.get().await.expect("a pooled client");
    let rows = client
        .query(
            "SELECT column_name, data_type FROM information_schema.columns \
             WHERE table_name = 'adapter_job_items' AND table_schema = current_schema() \
             ORDER BY column_name",
            &[],
        )
        .await
        .expect("the information schema reads");
    let columns: Vec<(String, String)> = rows
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    let expected: Vec<(String, String)> = [
        ("admitted_before", "boolean"),
        ("canonical_body_identity", "bytea"),
        ("canonical_body_identity_known", "boolean"),
        ("code", "text"),
        ("delivery_attempt", "bigint"),
        ("event_time", "timestamp with time zone"),
        ("first_seen", "timestamp with time zone"),
        ("item_key", "text"),
        ("job_id", "text"),
        ("last_digest", "text"),
        ("last_seen", "timestamp with time zone"),
        ("prior_run_id", "text"),
        ("receiver_identity", "bytea"),
        ("receiver_identity_known", "boolean"),
        ("revision_possibly_admitted", "boolean"),
        ("run_id", "text"),
        ("sequence", "bigint"),
        ("status", "text"),
    ]
    .iter()
    .map(|(name, kind)| ((*name).to_string(), (*kind).to_string()))
    .collect();
    assert_eq!(
        columns, expected,
        "the item table carries exactly the identity-and-progress columns, no payload column at all"
    );
    for (name, kind) in &columns {
        assert!(
            kind != "json" && kind != "jsonb",
            "column {name} is {kind}, a type that can hold an item body"
        );
    }
    // The two bytea columns hold 32-octet digests only, never event bytes.
    let rows = client
        .query(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
             WHERE conrelid = 'adapter_job_items'::regclass AND contype = 'c' \
             AND pg_get_constraintdef(oid) LIKE '%octet_length%'",
            &[],
        )
        .await
        .expect("the item table constraints read");
    let digest_checks: Vec<String> = rows.into_iter().map(|row| row.get(0)).collect();
    for column in ["receiver_identity", "canonical_body_identity"] {
        assert!(
            digest_checks
                .iter()
                .any(|definition| { definition.contains(&format!("octet_length({column}) = 32")) }),
            "{column} is bounded to a 32-octet digest: {digest_checks:?}"
        );
    }
    // The state row keeps the cursor as engine-owned resume state, and
    // nothing else JSON-shaped.
    let rows = client
        .query(
            "SELECT column_name, data_type FROM information_schema.columns \
             WHERE table_name = 'adapter_job_state' AND table_schema = current_schema() \
             AND data_type IN ('json', 'jsonb')",
            &[],
        )
        .await
        .expect("the information schema reads");
    let json_columns: Vec<String> = rows.into_iter().map(|row| row.get(0)).collect();
    assert_eq!(
        json_columns,
        vec!["position".to_string()],
        "the only JSON column is the engine's own opaque cursor, never an item payload"
    );
}

/// Step 1: the lease refuses a second pass until the first releases it,
/// and a released or expired lease grants again.
#[tokio::test]
async fn the_lease_refuses_a_second_pass_until_the_first_releases() {
    let isolated = isolated().await;
    let client = isolated.pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row creates");
    assert!(
        store::take_lease(&client, "case-daily", Duration::from_secs(60), Production)
            .await
            .expect("the first lease grants")
            .is_some(),
        "a fresh lease grants"
    );
    assert!(
        store::take_lease(&client, "case-daily", Duration::from_secs(60), Production)
            .await
            .expect("the second lease answers")
            .is_none(),
        "a live lease refuses a second grant"
    );
    // An expired lease grants again.
    client
        .execute(
            "UPDATE adapter_job_state SET lease_expires = now() - interval '1 second' \
             WHERE job_id = $1",
            &[&"case-daily"],
        )
        .await
        .expect("the lease expires");
    let held = store::take_lease(&client, "case-daily", Duration::from_secs(60), Production)
        .await
        .expect("the renewed lease answers")
        .expect("an expired lease grants again");
    // A completed pass releases its lease under its own epoch.
    store::complete_pass(
        &client,
        "case-daily",
        held.token,
        None,
        false,
        store::RescanProgress::None,
        store::PassFinished {
            at: SystemTime::now(),
            posture: registry_platform_config::Posture::Production,
        },
    )
    .await
    .expect("the pass completes");
    assert!(
        store::take_lease(&client, "case-daily", Duration::from_secs(60), Production)
            .await
            .expect("the released lease answers")
            .is_some(),
        "a released lease grants again"
    );
}

/// A pass whose lease another pass holds refuses whole: no page read,
/// no item staged, and the position untouched.
#[tokio::test]
async fn a_pass_whose_lease_is_held_refuses_whole() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    // Hold the lease the way a concurrent pass would.
    {
        let client = pool.get().await.expect("a pooled client");
        store::ensure_state(&client, "case-daily")
            .await
            .expect("the state row creates");
        store::take_lease(&client, "case-daily", Duration::from_secs(600), Production)
            .await
            .expect("the lease grants");
    }
    let destination = NullDestination::new();
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(
        report.stopped,
        Some(StopReason::LeaseHeld),
        "the held lease refuses the pass"
    );
    assert_eq!(report.items_read, 0, "a refused pass reads no page");
    assert!(
        destination.recorded().is_empty(),
        "a refused pass delivers nothing"
    );
    let row = state(&pool, "case-daily").await;
    assert!(row.position.is_none(), "a refused pass leaves no position");
}

/// The happy path: new items stage, deliver, and settle with the
/// destination's references, and the page's cursor becomes the
/// position; a second pass over the same page skips every item.
#[tokio::test]
async fn a_pass_hands_off_new_items_and_the_next_pass_skips_them() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    let destination =
        ScriptedDestination::script(vec![acknowledged("run-a"), acknowledged("run-b")]);
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(report.stopped, None, "the pass settles its page");
    assert_eq!(report.items_read, 2);
    assert_eq!(report.items_new, 2);
    assert_eq!(report.items_acknowledged, 2);
    assert_eq!(report.items_refused, 0);
    let row = state(&pool, "case-daily").await;
    assert_eq!(
        row.position,
        Some(json!("p2")),
        "the page's next cursor is the saved position"
    );
    assert!(row.last_pass_stop.is_none(), "a settled pass names no stop");
    let first = item(&pool, "submissions/a")
        .await
        .expect("the first item row");
    assert_eq!(first.status, ItemStatus::Acknowledged);
    assert_eq!(first.run_id.as_deref(), Some("run-a"));
    assert_eq!(first.sequence, 1);
    assert!(
        first.admitted_before,
        "an acknowledged item counts as admitted"
    );
    // The second pass over the same page (the double repeats its last
    // reply) skips both settled items and delivers nothing.
    let second = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(second.items_read, 2);
    assert_eq!(second.items_skipped, 2, "both settled items skip");
    assert_eq!(second.items_new, 0);
    assert_eq!(destination.delivered().len(), 2, "no re-delivery happened");
}

/// The at-least-once hand-off: a row staged `pending` and abandoned, the
/// crash of the brief, is re-delivered by the next pass with identical
/// identity and bytes, and the sequence does not move.
#[tokio::test]
async fn a_crash_before_the_answer_replays_identical_bytes() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    // The crash: the row is staged, the delivery never happens.
    let client = pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let items = registry_adapter_engine::job::run_job_page(&program, None)
        .await
        .expect("the page runs")
        .page;
    let first = &items.items[0];
    let digest =
        registry_adapter_job::projection::item_digest(&program.job.projection, &first.value)
            .expect("the item projects");
    // A crashed holder leaves its lease to expire by time; a short lease
    // stands in for the crash, so the follow-up pass waits it out instead of
    // finding it held.
    let lease_length = Duration::from_secs(3);
    let lease = store::take_lease(&client, "case-daily", lease_length, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    let staged = store::stage_item(
        &mut pool.get().await.expect("a pooled client"),
        "case-daily",
        &first.key,
        &digest,
        false,
        SystemTime::now(),
        lease.token,
        lease_length,
    )
    .await
    .expect("the row stages")
    .expect("a new item stages");
    assert_eq!(staged.sequence, 1);
    drop(client);
    let row = item(&pool, &first.key).await.expect("the staged row");
    assert_eq!(
        row.status,
        ItemStatus::Pending,
        "the crash left the row pending"
    );
    // The crashed lease expires by time; the next pass waits it out.
    tokio::time::sleep(lease_length + Duration::from_millis(100)).await;
    // The next pass re-delivers the same identity and bytes.
    let destination =
        ScriptedDestination::script(vec![acknowledged("run-recovered"), acknowledged("run-b")]);
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(report.items_redelivered, 1, "the pending row re-delivers");
    assert_eq!(report.items_new, 1, "the page's other item is new");
    let delivered = destination.delivered();
    let replay = delivered
        .iter()
        .find(|item| item.key == first.key)
        .expect("the crashed hand-off replayed");
    assert_eq!(
        replay.sequence, 1,
        "the re-delivery carries the staged sequence"
    );
    assert_eq!(
        replay.digest, digest,
        "the re-delivery carries the staged digest"
    );
    assert_eq!(
        replay.projected,
        registry_adapter_job::projection::project(&program.job.projection, &first.value),
        "the re-delivery carries the same projected bytes"
    );
    let row = item(&pool, &first.key).await.expect("the settled row");
    assert_eq!(row.status, ItemStatus::Acknowledged);
    assert_eq!(row.run_id.as_deref(), Some("run-recovered"));
}

#[tokio::test]
async fn a_flat_dotted_child_in_the_second_item_refuses_the_page_before_staging() {
    let mut first = reviewed::row();
    first["contacts"][0]["office"] = json!({"name":"nested"});
    let mut last = reviewed::row();
    last["id"] = json!("two");
    last["contacts"][1]["office.name"] = json!("flat");
    let fixture = reviewed::fixture_with_rows("immediate", vec![first, last]).await;
    let mut job: Value = serde_json::from_slice(&std::fs::read(&fixture.job).unwrap()).unwrap();
    job["projection"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!("contacts[].office.name"));
    std::fs::write(&fixture.job, serde_json::to_vec(&job).unwrap()).unwrap();
    let program = compile(&fixture).await;
    let pool = isolated().await.pool;
    let destination =
        ScriptedDestination::script(vec![acknowledged("first"), acknowledged("second")]);
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(report.items_read, 2);
    assert!(destination.delivered().is_empty());
    assert_eq!(report.items_new, 0);
    assert_eq!(
        report.stopped,
        Some(StopReason::PageFault {
            code: registry_adapter_job::pass::PROJECTION_FLAT_DOTTED_NAME.to_owned(),
            record: None
        })
    );
    for key in ["submissions/one", "submissions/two"] {
        assert!(item(&pool, key).await.is_none());
    }
}

#[tokio::test]
async fn a_malformed_reviewed_child_in_the_last_item_stops_before_staging_the_page() {
    let pool = isolated().await.pool;
    let client = pool.get().await.unwrap();
    let token = leased(&client).await;
    let cursor = json!("page-2");
    store::complete_pass(
        &client,
        "case-daily",
        token,
        Some(&cursor),
        false,
        store::RescanProgress::None,
        store::PassFinished {
            at: SystemTime::now(),
            posture: Production,
        },
    )
    .await
    .unwrap();
    drop(client);
    let destination = IdentifiedDestination::script_for(
        DeliveryFamily::Breg,
        [0x11; 32],
        vec![acknowledged("first"), acknowledged("second")],
    );
    for contacts in [
        None,
        Some(Value::Null),
        Some(json!({})),
        Some(json!([{}, 1])),
        Some(json!(vec![json!({}); 101])),
        Some(json!([{"id": []}])),
    ] {
        let mut last = json!({"id":"two","zones":[]});
        if let Some(contacts) = contacts {
            last["contacts"] = contacts;
        }
        let fixture = reviewed::fixture_with_rows("immediate", vec![reviewed::row(), last]).await;
        let program = compile(&fixture).await;
        let report = run_pass(&pool, &program, &destination, options(20)).await;
        assert_eq!(report.items_read, 2);
        assert_eq!(
            report.stopped,
            Some(StopReason::PageFault {
                code: "adapter.job.projection-shape".into(),
                record: None,
            })
        );
        assert!(destination.delivered().is_empty());
        assert_eq!(report.items_new, 0);
        for key in ["submissions/one", "submissions/two"] {
            assert!(item(&pool, key).await.is_none());
        }
        assert_eq!(
            state(&pool, "case-daily").await.position.as_ref(),
            Some(&cursor)
        );
    }

    let last = json!({"id":"two","contacts":[],"zones":[]});
    let fixture = reviewed::fixture_with_rows("immediate", vec![reviewed::row(), last]).await;
    let program = compile(&fixture).await;
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(report.stopped, None);
    assert_eq!(report.items_acknowledged, 2);
    assert_eq!(destination.delivered()[1].projected["contacts"], json!([]));
    assert!(state(&pool, "case-daily").await.position.is_none());
}

#[tokio::test]
async fn a_pending_breg_retry_maps_once_and_sends_the_operation_it_identified() {
    use registry_adapter_job::destination::PreparedDelivery;
    use std::sync::atomic::AtomicUsize;
    struct Destination {
        calls: AtomicUsize,
        sent: AtomicUsize,
    }
    impl Destination {
        fn map(&self, item: &DeliverableItem) -> Result<serde_json::Value, &'static str> {
            // Only the pending redelivery has a one-call budget. The initial
            // delivery can reach the receiver even on a double-mapping host.
            if self.calls.fetch_add(1, Ordering::SeqCst) > 0 && self.sent.load(Ordering::SeqCst) > 0
            {
                return Err("adapter.job.breg-mapping-refused");
            }
            Ok(item.projected.clone())
        }
        fn send(&self, input: serde_json::Value) -> HandOffOutcome {
            assert_eq!(input["contacts"][0]["id"], "2");
            match self.sent.fetch_add(1, Ordering::SeqCst) {
                0 => HandOffOutcome::StopPass {
                    code: "adapter.job.breg-outcome-uncertain".into(),
                },
                1 => acknowledged("recovered"),
                _ => panic!("unexpected delivery"),
            }
        }
    }
    impl JobDestination for Destination {
        fn prepare_delivery<'a>(
            &'a self,
            _: &'a JobIdentity,
            item: &'a DeliverableItem,
        ) -> PreparedDelivery<'a> {
            PreparedDelivery::mapped(
                DeliveryFamily::Breg,
                [0x11; 32],
                self.map(item),
                |_| [0x33; 32],
                move |operation| self.send(operation),
            )
        }
        fn delivery_identity(
            &self,
            _: &JobIdentity,
            item: &DeliverableItem,
        ) -> Option<DeliveryIdentity> {
            Some(DeliveryIdentity {
                family: DeliveryFamily::Breg,
                receiver: [0x11; 32],
                canonical_body: self.map(item).map(|_| [0x33; 32]).map_err(|_| ()),
            })
        }
        fn deliver<'a>(
            &'a self,
            _: &'a JobIdentity,
            item: &'a DeliverableItem,
        ) -> Pin<Box<dyn Future<Output = HandOffOutcome> + Send + 'a>> {
            Box::pin(async move {
                match self.map(item) {
                    Ok(operation) => self.send(operation),
                    Err(code) => refused(code),
                }
            })
        }
    }
    let fixture = reviewed::fixture("immediate").await;
    let program = compile(&fixture).await;
    let pool = isolated().await.pool;
    let destination = Destination {
        calls: AtomicUsize::new(0),
        sent: AtomicUsize::new(0),
    };
    let initial = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(
        initial.stopped,
        Some(StopReason::DestinationStop {
            code: "adapter.job.breg-outcome-uncertain".into()
        })
    );
    let pending = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(pending.status, ItemStatus::Pending);
    assert_eq!(destination.calls.swap(0, Ordering::SeqCst), 1);
    let retry = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(retry.items_redelivered, 1);
    let recovered = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(recovered.status, ItemStatus::Acknowledged);
    assert_eq!(recovered.sequence, pending.sequence);
    assert_eq!(recovered.run_id.as_deref(), Some("recovered"));
    assert_eq!(retry.items_refused, 0);
    assert_eq!(destination.calls.load(Ordering::SeqCst), 1);
    assert_eq!(destination.sent.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_reviewed_job_requires_a_breg_identity_before_polling_the_delivery() {
    let fixture = reviewed::fixture("immediate").await;
    let program = compile(&fixture).await;
    let pool = isolated().await.pool;
    let missing = ScriptedDestination::script(vec![acknowledged("unexpected")]);
    let wrong = IdentifiedDestination::script([0x11; 32], vec![acknowledged("unexpected")]);
    for destination in [&missing as &dyn JobDestination, &wrong] {
        let result = run_pass(&pool, &program, destination, options(20)).await;
        assert!(missing.delivered().is_empty() && wrong.delivered().is_empty());
        assert_eq!(result.items_acknowledged, 0);
        assert_eq!(
            result.stopped,
            Some(StopReason::DestinationStop {
                code: registry_adapter_job::pass::BREG_RECEIVER_CHANGED.into()
            })
        );
        assert_eq!(
            item(&pool, "submissions/one").await.unwrap().status,
            ItemStatus::Pending
        );
        assert!(state(&pool, "case-daily").await.position.is_none());
    }
    let bound = BregShapedDestination::script(vec![acknowledged("recovered")]);
    let result = run_pass(&pool, &program, &bound, options(20)).await;
    assert_eq!(result.items_acknowledged, 1);
    assert_eq!(bound.writes().len(), 1);

    // A changed row after admission has no new operation to identify.
    // Keep the prior reference locally without polling the destination.
    let mut changed = reviewed::row();
    changed["contacts"][0]["id"] = json!("3");
    let updated = reviewed::fixture_with_rows("immediate", vec![changed]).await;
    let update = compile(&updated).await;
    let held = run_pass(&pool, &update, &missing, options(20)).await;
    assert!(missing.delivered().is_empty());
    assert_eq!(held.items_held, 1);
    let row = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(row.status, ItemStatus::Held);
    assert_eq!(row.code.as_deref(), Some("adapter.job.revised-item"));
    assert_eq!(row.run_id.as_deref(), Some("recovered"));
}

#[tokio::test]
async fn a_reviewed_job_cannot_settle_a_refused_mapping_at_a_fixture_receiver() {
    let fixture = reviewed::fixture("proposal").await;
    reviewed::replace_pack(&fixture, |p| p.replace("home: H", "unknown: H"));
    let db = isolated().await;
    let receiver = FixtureReceiver::start(vec![Scripted::Acknowledge {
        run_id: Some("unexpected".into()),
    }])
    .await;
    let attempt = run_job(&db.url, fixture_pass_args(&fixture, &receiver)).await;
    assert!(receiver.requests().is_empty());
    assert!(fixture.double.requests().is_empty());
    assert!(!attempt.status.success());
    let diagnostic = String::from_utf8(attempt.stderr).unwrap();
    assert!(diagnostic.contains("--fixture") && diagnostic.contains("--dry-run"));
    assert!(diagnostic.contains("metadata") && diagnostic.contains("mapping preview"));
    assert!(item(&db.pool, "submissions/one").await.is_none());
    let preview = run_job(&db.url, job_args("pass", &fixture, &["--dry-run"])).await;
    assert!(preview.status.success());
    assert_eq!(fixture.double.requests().len(), 1);
    let report: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(report["itemsAcknowledged"], 0);
    assert_eq!(report["wouldDeliver"][0]["key"], "submissions/one");
    assert!(report["wouldDeliver"][0].get("projected").is_none());
    let shown = run_job(
        &db.url,
        job_args("pass", &fixture, &["--dry-run", "--show-values"]),
    )
    .await;
    assert!(shown.status.success());
    let report: Value = serde_json::from_slice(&shown.stdout).unwrap();
    assert_eq!(report["itemsAcknowledged"], 0);
    assert_eq!(
        report["wouldDeliver"][0]["projected"],
        json!({
            "contacts":[{"id":"2","role":"home","zone":"A"},{"id":"1","role":"home","zone":"A"}],
            "zones":[{"id":"A","label":"North"}]
        })
    );
    assert!(item(&db.pool, "submissions/one").await.is_none());
    assert!(receiver.requests().is_empty());
}

struct RefusingMapping<'a>(&'a registry_adapter_engine::job::JobProgram);

impl JobDestination for RefusingMapping<'_> {
    fn delivery_identity(
        &self,
        _job: &JobIdentity,
        item: &DeliverableItem,
    ) -> Option<DeliveryIdentity> {
        let registry_adapter_core::JobDestination::DirectBreg { mapping, .. } =
            &self.0.job.destination
        else {
            unreachable!()
        };
        let result = self
            .0
            .map_destination(mapping, &json!({"body":item.projected}));
        assert!(result.is_err());
        Some(DeliveryIdentity {
            family: DeliveryFamily::Breg,
            receiver: [0x11; 32],
            canonical_body: Err(()),
        })
    }

    fn deliver<'a>(
        &'a self,
        _job: &'a JobIdentity,
        _item: &'a DeliverableItem,
    ) -> Pin<Box<dyn Future<Output = HandOffOutcome> + Send + 'a>> {
        panic!("a refused transformation must never reach the send seam")
    }
}

#[tokio::test]
async fn refused_reviewed_transform_stops_before_handoff_in_both_modes() {
    for mode in ["immediate", "proposal"] {
        let fixture = reviewed::fixture(mode).await;
        reviewed::replace_pack(&fixture, |p| p.replace("home: H", "unknown: H"));
        let program = compile(&fixture).await;
        let pool = isolated().await.pool;
        let result = run_pass(&pool, &program, &RefusingMapping(&program), options(20)).await;
        assert_eq!(result.items_refused, 1);
        assert_eq!(
            result.refusals_by_code["adapter.job.breg-mapping-refused"],
            1
        );
        assert_eq!(result.items_acknowledged, 0);
    }
}

#[tokio::test]
async fn an_interrupted_mapping_refusal_settles_only_under_the_original_reviewed_plan() {
    let fixture = reviewed::fixture("immediate").await;
    reviewed::replace_pack(&fixture, |p| p.replace("home: H", "unknown: H"));
    let original = compile(&fixture).await;
    let pool = isolated().await.pool;
    // The mapping failed before any hand-off. Lose only the refusal write.
    pool.get()
        .await
        .unwrap()
        .batch_execute(
            "ALTER TABLE adapter_job_items ADD CONSTRAINT interrupt_refusal \
             CHECK (status <> 'refused')",
        )
        .await
        .unwrap();
    let interrupted = run_pass(&pool, &original, &RefusingMapping(&original), options(20)).await;
    assert_eq!(
        interrupted.stopped,
        Some(StopReason::PageFault {
            code: "adapter.job.store-refused:cause:sqlstate-23514".into(),
            record: None,
        })
    );
    let code = "adapter.job.breg-mapping-refused";
    assert_eq!(interrupted.refusals_by_code[code], 1);
    let staged = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(staged.status, ItemStatus::Pending);
    assert!(!staged.admitted_before);
    pool.get()
        .await
        .unwrap()
        .batch_execute("ALTER TABLE adapter_job_items DROP CONSTRAINT interrupt_refusal")
        .await
        .unwrap();

    // Even another plan that refuses this same input cannot settle it.
    reviewed::replace_pack(&fixture, |p| p.replace("work: W", "work: Workplace"));
    let changed = compile(&fixture).await;
    assert_ne!(changed.mapping_identity(), original.mapping_identity());
    let drifted = run_pass(&pool, &changed, &RefusingMapping(&changed), options(20)).await;
    assert_eq!(
        drifted.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::BREG_BODY_CHANGED.into()
        })
    );
    assert_eq!(drifted.items_refused, 0);
    let pending = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(pending.status, ItemStatus::Pending);
    assert_eq!(pending.sequence, staged.sequence);
    assert!(!pending.admitted_before);
    assert!(state(&pool, "case-daily").await.position.is_none());

    let recovered = run_pass(&pool, &original, &RefusingMapping(&original), options(20)).await;
    assert_eq!(recovered.stopped, None);
    assert_eq!(recovered.items_redelivered, 1);
    assert_eq!(recovered.items_refused, 1);
    assert_eq!(recovered.refusals_by_code[code], 1);
    assert_eq!(recovered.items_acknowledged, 0);
    let settled = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(settled.status, ItemStatus::Refused);
    assert_eq!(settled.code.as_deref(), Some(code));
    assert_eq!(settled.sequence, staged.sequence);
    assert!(!settled.admitted_before);
}

async fn legacy_with_matching_projection(mut clean: Value) -> JobFixture {
    for contact in clean["contacts"].as_array_mut().unwrap() {
        contact.as_object_mut().unwrap().remove("hidden");
    }
    clean["zones"][0]
        .as_object_mut()
        .unwrap()
        .remove("internal");
    let legacy = JobFixture::start_direct_breg(
        vec![(200, json!({"data":[clean],"nextCursor":null}))],
        "http://127.0.0.1:1",
        "http://127.0.0.1:1/token",
    )
    .await;
    let mut config = serde_json::to_value(compile(&legacy).await.job).unwrap();
    config["projection"]["fields"] = json!(["contacts", "zones"]);
    std::fs::write(&legacy.job, serde_json::to_vec(&config).unwrap()).unwrap();
    legacy
}

#[tokio::test]
async fn a_mapping_refusal_after_an_uncertain_handoff_keeps_the_bound_delivery_pending() {
    let fixture = reviewed::fixture("proposal").await;
    let program = compile(&fixture).await;
    let pool = isolated().await.pool;
    let uncertain = "adapter.job.breg-outcome-uncertain";
    let mut destination = IdentifiedDestination::script_for(
        DeliveryFamily::Breg,
        [0x11; 32],
        vec![HandOffOutcome::StopPass {
            code: uncertain.into(),
        }],
    );
    let first = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(
        first.stopped,
        Some(StopReason::DestinationStop {
            code: uncertain.into()
        })
    );
    assert_eq!(destination.delivered().len(), 1);
    let bound = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(bound.status, ItemStatus::Pending);

    let legacy = legacy_with_matching_projection(reviewed::row()).await;
    let unreviewed = compile(&legacy).await;
    let unfenced = ScriptedDestination::script(vec![acknowledged("unexpected")]);
    let stopped = run_pass(&pool, &unreviewed, &unfenced, options(20)).await;
    assert!(unfenced.delivered().is_empty());
    assert_eq!(
        stopped.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::BREG_RECEIVER_CHANGED.into()
        })
    );

    // The reviewed plan is unchanged, but this attempt cannot reproduce the body.
    destination.canonical_body = Err(());
    let retry = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(
        retry.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::BREG_BODY_CHANGED.into()
        })
    );
    assert_eq!(retry.items_refused, 0);
    assert_eq!(destination.delivered().len(), 1);
    let pending = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(pending.status, ItemStatus::Pending);
    assert_eq!(pending.sequence, bound.sequence);
    assert_eq!(pending.last_digest, bound.last_digest);
    assert!(state(&pool, "case-daily").await.position.is_none());
}

#[tokio::test]
async fn a_reviewed_plan_is_frozen_when_staging_even_if_the_first_receiver_bind_fails() {
    let fixture = reviewed::fixture("immediate").await;
    let original = compile(&fixture).await;
    let pool = isolated().await.pool;
    let destination = IdentifiedDestination::script_for(
        DeliveryFamily::Breg,
        [0x11; 32],
        vec![acknowledged("recovered")],
    );
    // Interrupt the pass after staging commits but before the first send.
    pool.get()
        .await
        .unwrap()
        .batch_execute(
            "ALTER TABLE adapter_job_items ADD CONSTRAINT interrupt_bind \
             CHECK (receiver_identity IS NULL)",
        )
        .await
        .unwrap();
    let interrupted = run_pass(&pool, &original, &destination, options(20)).await;
    assert_eq!(
        interrupted.stopped,
        Some(StopReason::PageFault {
            code: "adapter.job.store-refused:cause:sqlstate-23514".into(),
            record: None,
        })
    );
    assert_eq!(interrupted.items_new, 1);
    assert!(destination.delivered().is_empty());
    let staged = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(staged.status, ItemStatus::Pending);
    pool.get()
        .await
        .unwrap()
        .batch_execute("ALTER TABLE adapter_job_items DROP CONSTRAINT interrupt_bind")
        .await
        .unwrap();

    reviewed::replace_pack(&fixture, |p| p.replace("work: W", "work: Workplace"));
    let changed = compile(&fixture).await;
    let registry_adapter_core::JobDestination::DirectBreg { mapping, .. } =
        &original.job.destination
    else {
        unreachable!()
    };
    let body =
        registry_adapter_job::projection::reviewed(&original.job.projection, &reviewed::row())
            .unwrap();
    let exchange = json!({"body": body});
    assert_eq!(
        original.map_destination(mapping, &exchange).unwrap(),
        changed.map_destination(mapping, &exchange).unwrap()
    );
    let retry = run_pass(&pool, &changed, &destination, options(20)).await;
    assert_eq!(
        retry.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::BREG_BODY_CHANGED.into()
        })
    );
    assert!(destination.delivered().is_empty());
    let pending = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(pending.status, ItemStatus::Pending);
    assert_eq!(pending.sequence, staged.sequence);
    assert_eq!(pending.last_digest, staged.last_digest);
    assert!(state(&pool, "case-daily").await.position.is_none());

    // An older job can construct the same projection using whole arrays.
    // Even an unfenced destination must not settle the interrupted row.
    let legacy = legacy_with_matching_projection(reviewed::row()).await;
    let unreviewed = compile(&legacy).await;
    assert!(unreviewed.mapping_identity().is_none());
    let unfenced = ScriptedDestination::script(vec![acknowledged("unexpected")]);
    let stopped = run_pass(&pool, &unreviewed, &unfenced, options(20)).await;
    assert!(unfenced.delivered().is_empty());
    assert_eq!(
        stopped.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::BREG_BODY_CHANGED.into()
        })
    );

    // A caller with no reviewed model cannot take over the unbound row.
    let mut client = pool.get().await.unwrap();
    let token = leased(&client).await;
    assert!(matches!(
        store::bind_delivery_identity(
            &mut client,
            "case-daily",
            "submissions/one",
            &[0x11; 32],
            &[0x31; 32],
            1,
            false,
            token,
            Duration::from_secs(60),
        )
        .await,
        Err(store::StoreError::CanonicalBodyIdentityChanged)
    ));
    store::stop_pass(
        &client,
        "case-daily",
        token,
        "destination-stop:adapter.job.breg-body-changed",
        store::PassFinished {
            at: SystemTime::now(),
            posture: Production,
        },
    )
    .await
    .unwrap();
    drop(client);

    let recovered = run_pass(&pool, &original, &destination, options(20)).await;
    assert_eq!(recovered.stopped, None);
    assert_eq!(recovered.items_redelivered, 1);
    assert_eq!(recovered.items_acknowledged, 1);
    assert_eq!(destination.delivered().len(), 1);
    let settled = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(settled.sequence, staged.sequence);
    assert_eq!(settled.status, ItemStatus::Acknowledged);
    assert_eq!(settled.run_id.as_deref(), Some("recovered"));
}

#[tokio::test]
async fn an_interrupted_reviewed_hold_cannot_be_acknowledged_by_a_legacy_job() {
    let pool = isolated().await.pool;
    let fixture = reviewed::fixture("immediate").await;
    let original = compile(&fixture).await;
    let receiver = BregShapedDestination::script(vec![acknowledged("original")]);
    let sent = run_pass(&pool, &original, &receiver, options(20)).await;
    assert_eq!(sent.items_acknowledged, 1);
    let mut revision = reviewed::row();
    revision["contacts"][0]["id"] = json!("3");
    let fixture = reviewed::fixture_with_rows("immediate", vec![revision.clone()]).await;
    let revised = compile(&fixture).await;
    pool.get()
        .await
        .unwrap()
        .batch_execute(
            "ALTER TABLE adapter_job_items ADD CONSTRAINT interrupt_hold CHECK (status <> 'held')",
        )
        .await
        .unwrap();
    let interrupted = run_pass(&pool, &revised, &receiver, options(20)).await;
    assert_eq!(
        interrupted.stopped,
        Some(StopReason::PageFault {
            code: "adapter.job.store-refused:cause:sqlstate-23514".into(),
            record: None,
        })
    );
    pool.get()
        .await
        .unwrap()
        .batch_execute("ALTER TABLE adapter_job_items DROP CONSTRAINT interrupt_hold")
        .await
        .unwrap();
    let legacy = legacy_with_matching_projection(revision).await;
    let unfenced = ScriptedDestination::script(vec![acknowledged("unexpected")]);
    let stopped = run_pass(&pool, &compile(&legacy).await, &unfenced, options(20)).await;
    assert!(unfenced.delivered().is_empty());
    assert_eq!(
        stopped.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::BREG_BODY_CHANGED.into()
        })
    );
    let retry = run_pass(&pool, &revised, &receiver, options(20)).await;
    assert_eq!(retry.items_held, 1);
    assert_eq!(receiver.writes().len(), 1);
    let held = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(held.run_id.as_deref(), Some("original"));
    assert_eq!(held.status, ItemStatus::Held);
}

#[tokio::test]
async fn a_completed_refusal_can_use_a_new_reviewed_plan_only_on_an_explicit_rescan() {
    let fixture = reviewed::fixture("immediate").await;
    let pool = isolated().await.pool;
    let original = compile(&fixture).await;
    let destination = IdentifiedDestination::script_for(
        DeliveryFamily::Breg,
        [0x11; 32],
        vec![refused("operation.invalid"), acknowledged("corrected")],
    );
    let first = run_pass(&pool, &original, &destination, options(20)).await;
    assert_eq!(first.items_refused, 1);
    reviewed::replace_pack(&fixture, |p| p.replace("work: W", "work: Workplace"));
    let changed = compile(&fixture).await;
    assert_ne!(original.mapping_identity(), changed.mapping_identity());
    let normal = run_pass(&pool, &changed, &destination, options(20)).await;
    assert_eq!(normal.items_skipped, 1);
    assert_eq!(destination.delivered().len(), 1);
    // Interrupt the rescan between staging the approved replacement plan
    // and freezing its operation. Only that new plan may resume it.
    pool.get()
        .await
        .unwrap()
        .batch_execute(
            "ALTER TABLE adapter_job_items ADD CONSTRAINT interrupt_rescan \
         CHECK (receiver_identity IS NULL) NOT VALID",
        )
        .await
        .unwrap();
    let interrupted = run_pass(
        &pool,
        &changed,
        &destination,
        PassOptions {
            rescan: true,
            ..options(20)
        },
    )
    .await;
    assert_eq!(
        interrupted.stopped,
        Some(StopReason::PageFault {
            code: "adapter.job.store-refused:cause:sqlstate-23514".into(),
            record: None
        })
    );
    pool.get()
        .await
        .unwrap()
        .batch_execute("ALTER TABLE adapter_job_items DROP CONSTRAINT interrupt_rescan")
        .await
        .unwrap();
    let old = run_pass(&pool, &original, &destination, options(20)).await;
    assert_eq!(
        old.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::BREG_BODY_CHANGED.into()
        })
    );
    assert_eq!(destination.delivered().len(), 1);
    let rescan = run_pass(
        &pool,
        &changed,
        &destination,
        PassOptions {
            rescan: true,
            ..options(20)
        },
    )
    .await;
    assert_eq!(rescan.stopped, None);
    assert_eq!(rescan.items_acknowledged, 1);
    assert_eq!(rescan.items_redelivered, 1);
    assert_eq!(destination.delivered().len(), 2);
    let row = item(&pool, "submissions/one").await.unwrap();
    assert_eq!(row.status, ItemStatus::Acknowledged);
    assert_eq!(row.sequence, 1);
    assert_eq!(row.run_id.as_deref(), Some("corrected"));
}

#[tokio::test]
async fn pending_delivery_stops_before_a_second_send_when_only_an_unused_code_changes() {
    let fixture = reviewed::fixture("proposal").await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let original = IdentifiedDestination::script_for(
        DeliveryFamily::Breg,
        [0x11; 32],
        vec![HandOffOutcome::StopPass {
            code: "adapter.job.breg-outcome-uncertain".into(),
        }],
    );
    let first = run_pass(&pool, &program, &original, options(20)).await;
    assert!(matches!(
        first.stopped,
        Some(StopReason::DestinationStop { .. })
    ));
    assert_eq!(original.delivered().len(), 1);
    assert!(!original.delivered()[0]
        .projected
        .to_string()
        .contains("omit"));
    reviewed::replace_pack(&fixture, |p| p.replace("work: W", "work: Workplace"));
    let changed = compile(&fixture).await;
    let retry = IdentifiedDestination::script_for(DeliveryFamily::Breg, [0x11; 32], vec![]);
    let drifted = run_pass(&pool, &changed, &retry, options(20)).await;
    assert_eq!(
        drifted.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::BREG_BODY_CHANGED.into()
        })
    );
    assert!(retry.delivered().is_empty());
    let restored = IdentifiedDestination::script_for(
        DeliveryFamily::Breg,
        [0x11; 32],
        vec![acknowledged("recovered")],
    );
    let recovered = run_pass(&pool, &program, &restored, options(20)).await;
    assert_eq!(recovered.items_redelivered, 1);
    assert_eq!(restored.delivered().len(), 1);
}

/// A pending BReg delivery is fenced the same way, and its stop names BReg:
/// a different deployment, caller or Action stops before a second BReg call.
#[tokio::test]
async fn a_pending_breg_delivery_stops_on_receiver_drift_under_a_breg_code() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    let original = IdentifiedDestination::script_for(
        DeliveryFamily::Breg,
        [0x11; 32],
        vec![HandOffOutcome::StopPass {
            code: "adapter.job.breg-outcome-uncertain".to_string(),
        }],
    );
    let first = run_pass(&pool, &program, &original, options(20)).await;
    assert_eq!(original.delivered().len(), 1);
    assert!(matches!(
        first.stopped,
        Some(StopReason::DestinationStop { .. })
    ));

    let changed = IdentifiedDestination::script_for(DeliveryFamily::Breg, [0x22; 32], vec![]);
    let drifted = run_pass(&pool, &program, &changed, options(20)).await;
    assert_eq!(
        drifted.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::BREG_RECEIVER_CHANGED.to_string(),
        })
    );
    assert!(
        changed.delivered().is_empty(),
        "receiver drift stops before a second BReg call"
    );
    assert!(state(&pool, "case-daily").await.position.is_none());

    let restored = IdentifiedDestination::script_for(
        DeliveryFamily::Breg,
        [0x11; 32],
        vec![acknowledged("run-recovered"), acknowledged("run-b")],
    );
    let recovered = run_pass(&pool, &program, &restored, options(20)).await;
    assert_eq!(recovered.items_redelivered, 1);
}

/// A maybe-admitted delivery cannot be redirected under the same event id.
/// Deployment drift stops before a second recipient call, leaves the position
/// unchanged, and restoring the frozen identity resumes the pending attempt.
#[tokio::test]
async fn a_pending_delivery_stops_on_receiver_drift_and_recovers_on_equality() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    let original = IdentifiedDestination::script(
        [0x11; 32],
        vec![HandOffOutcome::StopPass {
            code: "adapter.job.coordinator.event.outcome-uncertain".to_string(),
        }],
    );
    let first = run_pass(&pool, &program, &original, options(20)).await;
    assert_eq!(original.delivered().len(), 1);
    assert!(matches!(
        first.stopped,
        Some(StopReason::DestinationStop { .. })
    ));

    let changed = IdentifiedDestination::script([0x22; 32], vec![]);
    let drifted = run_pass(&pool, &program, &changed, options(20)).await;
    assert_eq!(
        drifted.stopped,
        Some(StopReason::DestinationStop {
            code: registry_adapter_job::pass::COORDINATOR_RECEIVER_CHANGED.to_string(),
        })
    );
    assert!(
        changed.delivered().is_empty(),
        "receiver drift stops before a second recipient call"
    );
    assert!(state(&pool, "case-daily").await.position.is_none());

    let restored = IdentifiedDestination::script(
        [0x11; 32],
        vec![acknowledged("run-recovered"), acknowledged("run-b")],
    );
    let recovered = run_pass(&pool, &program, &restored, options(20)).await;
    assert_eq!(recovered.items_redelivered, 1);
    let delivered = restored.delivered();
    assert_eq!(delivered[0].delivery_attempt, 2);
    assert_eq!(
        delivered[0].event_time,
        original.delivered()[0].event_time,
        "the sequence event time remains frozen across the stopped drift"
    );
}

/// The stop rule: a run of consecutive refusals with one code stops the
/// pass with the position unchanged, the rows refused with their code,
/// and status naming the code.
#[tokio::test]
async fn a_refusal_run_stops_the_pass_with_the_position_unchanged() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    let destination =
        ScriptedDestination::script(vec![refused("schema.required"), refused("schema.required")]);
    let report = run_pass(&pool, &program, &destination, options(2)).await;
    assert_eq!(
        report.stopped,
        Some(StopReason::RefusalLimit {
            code: "schema.required".to_string()
        }),
        "two consecutive refusals with one code reach the limit of two"
    );
    assert_eq!(report.items_acknowledged, 0);
    assert_eq!(report.items_refused, 2);
    assert_eq!(
        report.refusals_by_code.get("schema.required"),
        Some(&2),
        "the refusals count by their code"
    );
    let row = state(&pool, "case-daily").await;
    assert!(
        row.position.is_none(),
        "a refused-run pass saves no position"
    );
    assert_eq!(
        row.last_pass_stop.as_deref(),
        Some("refusal-limit:schema.required"),
        "status names the code the pass stopped on"
    );
    assert_eq!(
        row.error_streak, 1,
        "a stopped pass counts into the error streak"
    );
    let first = item(&pool, "submissions/a").await.expect("the first row");
    assert_eq!(first.status, ItemStatus::Refused);
    assert_eq!(first.code.as_deref(), Some("schema.required"));
}

/// A deployment-level answer stops the pass immediately with the
/// position unchanged; the item it stopped on stays pending, the item
/// before it keeps its acknowledgement.
#[tokio::test]
async fn a_deployment_stop_leaves_the_position_unchanged() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    let destination = ScriptedDestination::script(vec![
        acknowledged("run-a"),
        HandOffOutcome::StopPass {
            code: "deployment.held".to_string(),
        },
    ]);
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(
        report.stopped,
        Some(StopReason::DestinationStop {
            code: "deployment.held".to_string()
        })
    );
    assert_eq!(
        report.items_acknowledged, 1,
        "the answer before the stop kept"
    );
    let row = state(&pool, "case-daily").await;
    assert!(row.position.is_none(), "a stopped pass saves no position");
    assert_eq!(
        row.last_pass_stop.as_deref(),
        Some("destination-stop:deployment.held"),
        "status names the destination's own code"
    );
    let second = item(&pool, "submissions/b").await.expect("the second row");
    assert_eq!(
        second.status,
        ItemStatus::Pending,
        "the item the stop landed on stays pending for the next pass"
    );
}

/// An item-scoped hold is a settled answer, not a deployment stop and
/// not a refusal. It advances the page, preserves the destination
/// reference, skips on ordinary and rescan passes while unchanged, and
/// a later source edit reaches the destination as a revision rather
/// than another first registration.
#[tokio::test]
async fn a_held_item_settles_and_stays_held_until_the_source_changes() {
    let mut changed = reply_page();
    changed["data"][0]["answers"]["age"] = json!("046");
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![
            (200, reply_page()),
            (200, reply_page()),
            (200, changed.clone()),
            (200, changed),
        ],
        job_fixture::Edits::Rescan(60),
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let destination = ScriptedDestination::script(vec![
        held("idempotency.key-reused", Some("proposal-a")),
        acknowledged("proposal-b"),
        held("adapter.job.revised-item", None),
    ]);

    let first = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(first.stopped, None, "a held item settles its page");
    assert_eq!(first.items_held, 1);
    assert_eq!(first.items_acknowledged, 1);
    assert_eq!(state(&pool, "case-daily").await.position, Some(json!("p2")));
    let held_row = item(&pool, "submissions/a").await.expect("the held row");
    assert_eq!(held_row.status, ItemStatus::Held);
    assert_eq!(held_row.code.as_deref(), Some("idempotency.key-reused"));
    assert_eq!(held_row.run_id.as_deref(), Some("proposal-a"));
    assert!(
        held_row.admitted_before,
        "a hold fences a later edit as possibly admitted"
    );

    let unchanged = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(unchanged.items_skipped, 2);
    assert_eq!(
        destination.delivered().len(),
        2,
        "an unchanged held row is not handed off again"
    );

    let revised = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(revised.items_changed, 1);
    assert_eq!(revised.items_held, 1);
    let deliveries = destination.delivered();
    let revision = deliveries.last().expect("the revision was handed off");
    assert_eq!(revision.key, "submissions/a");
    assert_eq!(revision.sequence, 2);
    assert!(revision.admitted_before);
    assert_eq!(revision.prior_run_id.as_deref(), Some("proposal-a"));
    let revised_row = item(&pool, "submissions/a")
        .await
        .expect("the revised held row");
    assert_eq!(revised_row.status, ItemStatus::Held);
    assert_eq!(
        revised_row.code.as_deref(),
        Some("adapter.job.revised-item")
    );
    assert_eq!(revised_row.prior_run_id.as_deref(), Some("proposal-a"));

    let still_held = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(still_held.items_skipped, 2);
    assert_eq!(destination.delivered().len(), 3);

    let client = pool.get().await.expect("a pooled client");
    let counts = store::item_counts(&client, "case-daily")
        .await
        .expect("status counts read");
    assert_eq!(counts.held, 1);
    assert_eq!(
        counts.holds_by_code.get("adapter.job.revised-item"),
        Some(&1)
    );
}

/// A source revert is still a change: A is accepted at sequence 1, B is
/// held as a revision at sequence 2, and byte-identical A is held as a
/// new revision at sequence 3. The original destination reference stays
/// beside both revisions, and unchanged ordinary and rescan passes do
/// not create another destination effect.
#[tokio::test]
async fn a_source_revert_advances_the_sequence_and_stays_held() {
    let original = reply_page();
    let mut changed = original.clone();
    changed["data"][0]["answers"]["age"] = json!("046");
    let empty = json!({"data": []});
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![
            (200, original.clone()),
            (200, changed),
            (200, empty.clone()),
            (200, original.clone()),
            (200, empty),
            (200, original.clone()),
            (200, original),
        ],
        job_fixture::Edits::Rescan(60),
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let destination = ScriptedDestination::script(vec![
        acknowledged("proposal-a"),
        acknowledged("proposal-b"),
        held("adapter.job.revised-item", None),
        held("adapter.job.revised-item", None),
    ]);

    let accepted = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(accepted.items_new, 2);
    assert_eq!(accepted.items_acknowledged, 2);
    assert_eq!(accepted.items_changed, 0);
    assert_eq!(accepted.items_held, 0);
    assert_eq!(state(&pool, "case-daily").await.position, Some(json!("p2")));
    let accepted_row = item(&pool, "submissions/a")
        .await
        .expect("the accepted A row");
    let original_digest = accepted_row.last_digest.clone();
    assert_eq!(accepted_row.sequence, 1);
    assert_eq!(accepted_row.status, ItemStatus::Acknowledged);
    assert_eq!(accepted_row.run_id.as_deref(), Some("proposal-a"));
    assert_eq!(accepted_row.prior_run_id, None);
    let original_delivery = destination
        .delivered()
        .into_iter()
        .find(|delivery| delivery.key == "submissions/a")
        .expect("the original A delivery");
    assert_eq!(original_delivery.sequence, 1);
    assert_eq!(original_delivery.digest, original_digest);
    assert_eq!(original_delivery.prior_run_id, None);

    let revised = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(revised.items_new, 0);
    assert_eq!(revised.items_changed, 1);
    assert_eq!(revised.items_held, 1);
    assert_eq!(revised.items_skipped, 1);
    assert_eq!(state(&pool, "case-daily").await.position, Some(json!("p2")));
    let revised_delivery = destination
        .delivered()
        .last()
        .cloned()
        .expect("the B revision delivery");
    assert_eq!(revised_delivery.key, "submissions/a");
    assert_eq!(revised_delivery.sequence, 2);
    assert_ne!(revised_delivery.digest, original_digest);
    assert_eq!(revised_delivery.prior_run_id.as_deref(), Some("proposal-a"));
    assert!(revised_delivery.admitted_before);
    let revised_row = item(&pool, "submissions/a").await.expect("the held B row");
    assert_eq!(revised_row.last_digest, revised_delivery.digest);
    assert_eq!(revised_row.sequence, 2);
    assert_eq!(revised_row.status, ItemStatus::Held);
    assert_eq!(
        revised_row.code.as_deref(),
        Some("adapter.job.revised-item")
    );
    assert_eq!(revised_row.run_id, None);
    assert_eq!(revised_row.prior_run_id.as_deref(), Some("proposal-a"));

    let completed_revision_rescan = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(completed_revision_rescan.items_read, 0);
    let revision_state = state(&pool, "case-daily").await;
    assert_eq!(revision_state.position, None);
    assert!(!revision_state.rescan_active);

    let reverted = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(
        reverted.items_new, 0,
        "the reverted A is not registered anew"
    );
    assert_eq!(reverted.items_changed, 1);
    assert_eq!(reverted.items_held, 1);
    assert_eq!(reverted.items_skipped, 1);
    assert_eq!(state(&pool, "case-daily").await.position, Some(json!("p2")));
    let reverted_delivery = destination
        .delivered()
        .last()
        .cloned()
        .expect("the reverted A delivery");
    assert_eq!(reverted_delivery.key, "submissions/a");
    assert_eq!(reverted_delivery.sequence, 3);
    assert_eq!(reverted_delivery.digest, original_digest);
    assert_eq!(
        reverted_delivery.prior_run_id.as_deref(),
        Some("proposal-a")
    );
    assert!(reverted_delivery.admitted_before);
    let reverted_row = item(&pool, "submissions/a")
        .await
        .expect("the held reverted A row");
    assert_eq!(reverted_row.last_digest, original_digest);
    assert_eq!(reverted_row.sequence, 3);
    assert_eq!(reverted_row.status, ItemStatus::Held);
    assert_eq!(
        reverted_row.code.as_deref(),
        Some("adapter.job.revised-item")
    );
    assert_eq!(reverted_row.run_id, None);
    assert_eq!(reverted_row.prior_run_id.as_deref(), Some("proposal-a"));

    let completed_revert_rescan = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(completed_revert_rescan.items_read, 0);
    assert_eq!(state(&pool, "case-daily").await.position, None);

    let unchanged = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(unchanged.items_skipped, 2);
    assert_eq!(unchanged.items_changed, 0);
    assert_eq!(unchanged.items_held, 0);
    assert_eq!(destination.delivered().len(), 4);
    assert_eq!(state(&pool, "case-daily").await.position, Some(json!("p2")));

    let unchanged_rescan = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(unchanged_rescan.items_skipped, 2);
    assert_eq!(unchanged_rescan.items_changed, 0);
    assert_eq!(unchanged_rescan.items_held, 0);
    assert_eq!(destination.delivered().len(), 4);
    let final_state = state(&pool, "case-daily").await;
    assert_eq!(final_state.position, Some(json!("p2")));
    assert!(final_state.rescan_active);
    let final_row = item(&pool, "submissions/a")
        .await
        .expect("the unchanged held A row");
    assert_eq!(final_row.last_digest, original_digest);
    assert_eq!(final_row.sequence, 3);
    assert_eq!(final_row.status, ItemStatus::Held);
    assert_eq!(final_row.code.as_deref(), Some("adapter.job.revised-item"));
    assert_eq!(final_row.run_id, None);
    assert_eq!(final_row.prior_run_id.as_deref(), Some("proposal-a"));

    let client = pool.get().await.expect("a pooled client");
    let counts = store::item_counts(&client, "case-daily")
        .await
        .expect("status counts read");
    assert_eq!(counts.pending, 0);
    assert_eq!(counts.acknowledged, 1);
    assert_eq!(counts.refused, 0);
    assert_eq!(counts.held, 1);
    assert_eq!(
        counts.holds_by_code.get("adapter.job.revised-item"),
        Some(&1)
    );
}

/// A page fault stops the pass under its closed code with the position
/// unchanged.
#[tokio::test]
async fn a_page_fault_stops_under_its_page_code() {
    let fixture = JobFixture::start(
        job_fixture::EMPTY_KEY_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let destination = NullDestination::new();
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(
        report.stopped,
        Some(StopReason::PageFault {
            code: "adapter.job.page-key".to_string(),
            record: None,
        }),
        "the empty-key page refuses under its own code"
    );
    assert_eq!(report.items_read, 0, "a refused page hands off no item");
    let row = state(&pool, "case-daily").await;
    assert!(row.position.is_none());
    assert_eq!(
        row.last_pass_stop.as_deref(),
        Some("page-fault:adapter.job.page-key"),
        "status names the page code"
    );
}

/// The rescan: a refused item retries only when the pass rescans from
/// the first page; unchanged items skip by digest in both passes; the
/// completed rescan stamps its own gate.
#[tokio::test]
async fn a_rescan_retries_the_refused_item_and_skips_the_unchanged_ones() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Rescan(3600),
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    // The first pass: the destination refuses the first item and takes
    // the second, and the page settles.
    let destination = ScriptedDestination::script(vec![
        refused("review.unavailable"),
        acknowledged("run-b"),
        acknowledged("run-a-retried"),
    ]);
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(report.stopped, None);
    assert_eq!(report.items_refused, 1);
    assert_eq!(report.items_acknowledged, 1);
    let row = state(&pool, "case-daily").await;
    assert_eq!(row.position, Some(json!("p2")));
    // A plain pass over the same page skips both: the refused item
    // retries only on a rescan.
    let plain = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(
        plain.items_skipped, 2,
        "a plain pass retries no refused item"
    );
    assert_eq!(plain.items_redelivered, 0);
    // The rescan runs from the first page, re-delivers the refused item
    // under the same identity, and skips the acknowledged one.
    let rescan_options = PassOptions {
        posture: registry_platform_config::Posture::Production,
        refusal_limit: 20,
        rescan: true,
        dry_run: false,
    };
    let rescan = run_pass(&pool, &program, &destination, rescan_options).await;
    assert_eq!(rescan.items_redelivered, 1, "the refused item retries");
    assert_eq!(rescan.items_skipped, 1, "the acknowledged item still skips");
    let delivered = destination.delivered();
    let retried = delivered
        .iter()
        .filter(|item| item.key == "submissions/a")
        .collect::<Vec<_>>();
    assert_eq!(retried.len(), 2, "the refused item was delivered twice");
    assert_eq!(
        retried[0].sequence, retried[1].sequence,
        "a re-delivery under the same digest does not move the sequence"
    );
    assert_eq!(retried[0].digest, retried[1].digest);
    assert_eq!(
        retried[0].projected, retried[1].projected,
        "identical bytes"
    );
    let first = item(&pool, "submissions/a").await.expect("the retried row");
    assert_eq!(first.status, ItemStatus::Acknowledged, "the retry settled");
    // The rescan traversal stays in progress: this page carried a next
    // cursor, so the marker holds and the gate stamps its time only at
    // the finite end, where the declared delay starts.
    let row = state(&pool, "case-daily").await;
    assert!(row.rescan_active, "the rescan traversal is in progress");
    assert!(
        row.last_rescan_at.is_none(),
        "the gate stamps at the finite end, not the traversal's first page"
    );
}

/// The BReg answers of a lost first write and a refused retry: the first
/// attempt's answer is lost, so the item stays pending, and the retry of
/// that same write is refused with a code that proves nothing about the
/// first attempt.
fn lost_then_refused_breg_answers() -> Vec<HandOffOutcome> {
    vec![
        HandOffOutcome::StopPass {
            code: "adapter.job.breg-outcome-uncertain".to_string(),
        },
        refused("adapter.job.breg-mapping-refused"),
        acknowledged("run-b"),
    ]
}

/// Drive the lost answer and the refused retry through two real passes
/// and return the number of BReg writes they made.
async fn lose_then_refuse_the_first_breg_write(
    pool: &Pool,
    program: &registry_adapter_engine::job::JobProgram,
    destination: &BregShapedDestination,
) -> usize {
    let lost = run_pass(pool, program, destination, options(20)).await;
    assert_eq!(
        lost.stopped,
        Some(StopReason::DestinationStop {
            code: "adapter.job.breg-outcome-uncertain".to_string()
        })
    );
    let pending = item(pool, "submissions/a").await.expect("the pending row");
    assert_eq!(pending.status, ItemStatus::Pending);
    let retried = run_pass(pool, program, destination, options(20)).await;
    assert_eq!(retried.stopped, None);
    assert_eq!(retried.items_redelivered, 1);
    assert_eq!(retried.items_refused, 1);
    let refused_row = item(pool, "submissions/a").await.expect("the refused row");
    assert_eq!(refused_row.status, ItemStatus::Refused);
    let writes = destination.writes();
    assert_eq!(
        writes
            .iter()
            .filter(|write| write.key == "submissions/a")
            .count(),
        2,
        "the lost write and its refused retry"
    );
    writes.len()
}

/// A refusal that answers the retry of a write whose answer was lost says
/// nothing about whether the first write landed, so the refused row stays
/// possibly admitted: a later source edit is held as a revised item for an
/// operator and never written to BReg again under a new command key.
#[tokio::test]
async fn a_refused_retry_after_a_lost_breg_answer_holds_a_later_edit() {
    let mut edited = reply_page();
    edited["data"][0]["answers"]["age"] = json!("046");
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page()), (200, reply_page()), (200, edited)],
        job_fixture::Edits::Ordered,
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let mut answers = lost_then_refused_breg_answers();
    // Answers a write of the edit, so a second registration fails the
    // assertions below rather than an empty script.
    answers.push(acknowledged("run-a-written-again"));
    let destination = BregShapedDestination::script(answers);
    let writes = lose_then_refuse_the_first_breg_write(&pool, &program, &destination).await;

    let edit = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(edit.stopped, None);
    assert_eq!(edit.items_changed, 1);
    assert_eq!(
        destination.writes().len(),
        writes,
        "the edit of a possibly admitted item reaches no BReg write"
    );
    assert_eq!(edit.items_held, 1);
    let held_row = item(&pool, "submissions/a").await.expect("the held row");
    assert_eq!(held_row.status, ItemStatus::Held);
    assert_eq!(held_row.code.as_deref(), Some("adapter.job.revised-item"));
    assert!(held_row.admitted_before);
    assert_eq!(held_row.sequence, 2);
}

/// The same lost answer and refused retry, then an explicit rescan with
/// no source edit: the rescan retries refused rows, but this one may have
/// been admitted, so it is held as a revised item instead of written again.
#[tokio::test]
async fn a_rescan_holds_a_refused_retry_after_a_lost_breg_answer() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Rescan(3600),
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let mut answers = lost_then_refused_breg_answers();
    answers.push(acknowledged("run-a-written-again"));
    let destination = BregShapedDestination::script(answers);
    let writes = lose_then_refuse_the_first_breg_write(&pool, &program, &destination).await;

    let rescan = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(rescan.stopped, None);
    assert_eq!(rescan.items_redelivered, 1, "the refused row is retried");
    assert_eq!(
        destination.writes().len(),
        writes,
        "the retry of a possibly admitted item reaches no BReg write"
    );
    assert_eq!(rescan.items_held, 1);
    let held_row = item(&pool, "submissions/a").await.expect("the held row");
    assert_eq!(held_row.status, ItemStatus::Held);
    assert_eq!(held_row.code.as_deref(), Some("adapter.job.revised-item"));
    assert_eq!(held_row.sequence, 1);
}

/// The control: a refusal of a first write whose answer arrived proves the
/// write had no effect, so the row is not marked and a later source edit
/// is written to BReg as before.
#[tokio::test]
async fn a_certain_first_breg_refusal_lets_a_later_edit_through() {
    let mut edited = reply_page();
    edited["data"][0]["answers"]["age"] = json!("046");
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page()), (200, edited)],
        job_fixture::Edits::Ordered,
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let destination = BregShapedDestination::script(vec![
        refused("adapter.job.breg-mapping-refused"),
        acknowledged("run-b"),
        acknowledged("run-a-edited"),
    ]);

    let first = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(first.stopped, None);
    assert_eq!(first.items_refused, 1);
    let refused_row = item(&pool, "submissions/a").await.expect("the refused row");
    assert_eq!(refused_row.status, ItemStatus::Refused);
    assert!(
        !refused_row.admitted_before,
        "a certain refusal of a first write is not marked"
    );

    let edit = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(edit.stopped, None);
    assert_eq!(edit.items_changed, 1);
    assert_eq!(edit.items_acknowledged, 1);
    let writes = destination.writes();
    assert_eq!(writes.len(), 3, "the edit is written to BReg");
    let written = writes.last().expect("the edit's write");
    assert_eq!(written.key, "submissions/a");
    assert_eq!(written.sequence, 2);
    assert!(!written.admitted_before);
    let row = item(&pool, "submissions/a").await.expect("the edited row");
    assert_eq!(row.status, ItemStatus::Acknowledged);
    assert_eq!(row.run_id.as_deref(), Some("run-a-edited"));
}

/// A rescan starts at the first page once, then follows the saved
/// cursor until the finite end instead of restarting page one on every
/// bounded pass.
#[tokio::test]
async fn an_active_rescan_continues_from_its_saved_cursor() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![
            (200, reply_page()),
            (
                200,
                json!({
                    "data": [{"id": "c"}],
                    "nextCursor": "p3"
                }),
            ),
            (200, json!({"data": [{"id": "d"}]})),
        ],
        job_fixture::Edits::Rescan(3600),
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let destination = ScriptedDestination::script(vec![
        acknowledged("run-a"),
        acknowledged("run-b"),
        acknowledged("run-c"),
        acknowledged("run-d"),
    ]);

    let first = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(first.items_read, 2);
    let row = state(&pool, "case-daily").await;
    assert_eq!(row.position, Some(json!("p2")));
    assert!(row.rescan_active, "the first page leaves the rescan active");

    let second = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(
        second.items_read, 1,
        "the continuation reads the second page"
    );
    let row = state(&pool, "case-daily").await;
    assert_eq!(row.position, Some(json!("p3")));
    assert!(
        row.rescan_active,
        "the second page leaves the rescan active"
    );

    let third = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(third.items_read, 1, "the continuation reads the final page");
    let requests = fixture.double.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].target, "/v1/submissions");
    assert_eq!(
        requests[1].target, "/v1/submissions?cursor=p2",
        "an explicit rescan option still resumes the active traversal"
    );
    assert_eq!(
        requests[2].target, "/v1/submissions?cursor=p3",
        "a plain pass also resumes the active traversal"
    );
    let row = state(&pool, "case-daily").await;
    assert!(row.position.is_none(), "the finite end clears the cursor");
    assert!(!row.rescan_active, "the finite end completes the rescan");
    assert!(
        row.last_rescan_at.is_some(),
        "completion stamps the rescan gate"
    );
}

/// An ongoing source holds its place at the tail: its empty page still
/// carries a cursor, so no finite end ever clears the position. A rescan
/// of such a source ends at the first empty page, where it has caught up
/// with the tail; the position stays at that cursor so the next ordinary
/// pass reads only what arrives after it.
#[tokio::test]
async fn a_rescan_of_an_ongoing_source_ends_when_it_reaches_the_tail() {
    let fixture = JobFixture::start_ongoing(
        job_fixture::PAGE_SCRIPT,
        vec![
            (200, reply_page()),
            (200, json!({"data": [], "nextCursor": "p2"})),
        ],
        job_fixture::Edits::Rescan(3600),
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let destination =
        ScriptedDestination::script(vec![acknowledged("run-a"), acknowledged("run-b")]);

    let first = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(first.stopped, None);
    assert_eq!(first.items_read, 2);
    let row = state(&pool, "case-daily").await;
    assert!(
        row.rescan_active,
        "a page with items leaves the rescan active"
    );

    let caught_up = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(caught_up.stopped, None);
    assert_eq!(caught_up.items_read, 0, "the tail page is empty");
    let row = state(&pool, "case-daily").await;
    assert_eq!(
        row.position,
        Some(json!("p2")),
        "the held tail cursor stays the position"
    );
    assert!(!row.rescan_active, "reaching the tail completes the rescan");
    assert!(
        row.last_rescan_at.is_some(),
        "completion stamps the rescan gate"
    );
}

/// A finite source ends only where its cursor clears: an empty page that
/// still carries a cursor is not the end, so the rescan stays active.
#[tokio::test]
async fn a_rescan_of_a_finite_source_continues_past_an_empty_page_with_a_cursor() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, json!({"data": [], "nextCursor": "p2"}))],
        job_fixture::Edits::Rescan(3600),
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let destination = ScriptedDestination::script(vec![]);

    let report = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(report.stopped, None);
    assert_eq!(report.items_read, 0);
    let row = state(&pool, "case-daily").await;
    assert_eq!(row.position, Some(json!("p2")));
    assert!(
        row.rescan_active,
        "a finite scan is not over while a cursor stands"
    );
    assert!(row.last_rescan_at.is_none());
}

/// An explicit rescan preview shows the first page even when a real
/// rescan is active, while its dry-run contract leaves that traversal's
/// saved cursor and marker untouched.
#[tokio::test]
async fn an_explicit_rescan_dry_run_restarts_without_moving_the_active_state() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Rescan(3600),
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let destination =
        ScriptedDestination::script(vec![acknowledged("run-a"), acknowledged("run-b")]);
    let first = run_pass(
        &pool,
        &program,
        &destination,
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(first.items_read, 2);
    let before = state(&pool, "case-daily").await;
    assert_eq!(before.position, Some(json!("p2")));
    assert!(before.rescan_active);

    let preview = run_pass(
        &pool,
        &program,
        &NullDestination::new(),
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: true,
        },
    )
    .await;
    assert_eq!(preview.items_read, 2);
    let requests = fixture.double.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].target, "/v1/submissions");
    assert_eq!(
        requests[1].target, "/v1/submissions",
        "the explicit rescan preview starts at the first page"
    );
    let after = state(&pool, "case-daily").await;
    assert_eq!(
        after.position, before.position,
        "the preview leaves the active traversal's cursor untouched"
    );
    assert_eq!(
        after.rescan_active, before.rescan_active,
        "the preview leaves the active traversal marker untouched"
    );

    let client = pool.get().await.expect("a pooled client");
    store::mark_rescan_due(&client, "case-daily", Production)
        .await
        .expect("the operator rescan is marked due");
    drop(client);
    let marked = state(&pool, "case-daily").await;
    assert_eq!(
        marked.position,
        Some(json!("p2")),
        "marking the rescan preserves the prior traversal's cursor until the pass starts"
    );
    assert!(
        !marked.rescan_active,
        "the explicit operator action abandons the active traversal"
    );
    let restarted = run_pass(
        &pool,
        &program,
        &NullDestination::new(),
        PassOptions {
            posture: registry_platform_config::Posture::Production,
            refusal_limit: 20,
            rescan: true,
            dry_run: false,
        },
    )
    .await;
    assert_eq!(restarted.items_read, 2);
    let requests = fixture.double.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[2].target, "/v1/submissions",
        "the marked operator rescan restarts despite the saved p2 cursor"
    );
}

/// The dry run writes nothing: no lease, no rows, no position, while the
/// report says what a real pass would have done.
#[tokio::test]
async fn the_dry_run_writes_nothing_and_reports_the_hand_offs() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    let destination = NullDestination::new();
    let options = PassOptions {
        posture: registry_platform_config::Posture::Production,
        refusal_limit: 20,
        rescan: false,
        dry_run: true,
    };
    let report = run_pass(&pool, &program, &destination, options).await;
    assert_eq!(report.stopped, None);
    assert_eq!(report.items_read, 2);
    assert_eq!(report.items_new, 2);
    assert_eq!(
        report.items_acknowledged, 2,
        "the preview destination acknowledges"
    );
    assert!(
        destination.recorded().len() == 2,
        "the preview recorded both hand-offs"
    );
    assert!(
        item(&pool, "submissions/a").await.is_none(),
        "the preview wrote no row"
    );
    let row = state(&pool, "case-daily").await;
    assert!(row.position.is_none(), "the preview saved no position");
    assert!(row.last_pass_at.is_none(), "the preview stamped no pass");
}

/// A page that ends the scan clears the position, and an idle pass
/// counts into the schedule's idle streak, which multiplies the
/// interval trigger's delay once its threshold is met.
#[tokio::test]
async fn the_schedule_counts_idle_passes_and_backoff_follows_the_state() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page_end()), (200, json!({"data": []}))],
        job_fixture::Edits::Ordered,
    )
    .await;
    let pool = isolated().await.pool;
    let program = compile(&fixture).await;
    let destination =
        ScriptedDestination::script(vec![acknowledged("run-c"), acknowledged("run-x")]);
    // The first pass reads the one-item page and reaches the finite end:
    // the position clears.
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(report.items_read, 1);
    let row = state(&pool, "case-daily").await;
    assert_eq!(row.position, None, "a finite end clears the position");
    assert_eq!(row.idle_streak, 0, "a pass that read an item is not idle");
    // The second pass reads the empty page: an idle pass.
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(report.items_read, 0);
    let row = state(&pool, "case-daily").await;
    assert_eq!(row.idle_streak, 1, "an empty pass counts as idle");
    // The interval trigger reads that streak: below the threshold the
    // base delay holds, at it the multiplier applies.
    let job_with_backoff = job_with_trigger(json!({
        "kind": "interval",
        "delayMilliseconds": 60000,
        "backoffIdleThreshold": 1,
        "backoffMultiplier": 3
    }));
    let now = SystemTime::now();
    let base = trigger::next_due(
        &job_with_backoff,
        &trigger_state(&(state(&pool, "case-daily").await)),
        now,
        now,
    )
    .expect("an interval trigger has a schedule");
    assert!(
        base > Duration::ZERO,
        "the pass just ran; the delay has not passed"
    );
    // A job whose trigger carries no backoff reads the same state at the
    // base delay; read at the same instant, the multiplied schedule sits
    // exactly two base delays beyond it.
    let plain = trigger::next_due(
        &program.job,
        &trigger_state(&state(&pool, "case-daily").await),
        now,
        now,
    )
    .expect("an interval trigger has a schedule");
    assert_eq!(
        base - plain,
        Duration::from_secs(120),
        "the met idle threshold sits two base delays beyond the plain schedule"
    );
}

/// The state row's projection digest follows the job's, so a projection
/// edit is visible in status, and the items re-flag through their own
/// digests on the next pass.
#[tokio::test]
async fn a_projection_edit_shows_in_the_state_and_reflags_the_items() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    let destination = ScriptedDestination::script(vec![
        acknowledged("run-a"),
        acknowledged("run-b"),
        acknowledged("run-a2"),
        acknowledged("run-b2"),
    ]);
    let first = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(first.items_new, 2);
    let row = state(&pool, "case-daily").await;
    assert_eq!(
        row.projection_digest.as_deref(),
        Some(program.job.projection_digest().as_str()),
        "the state row carries the job's projection digest"
    );
    // The second pass over the same page skips both items by digest.
    let second = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(second.items_skipped, 2);
    // With the projection digest absent from the state row, the pass
    // re-syncs it; the items whose digests were computed under the old
    // projection re-flag as changed on their next comparison.
    {
        let client = pool.get().await.expect("a pooled client");
        client
            .execute(
                "UPDATE adapter_job_items SET last_digest = 'sha256:1111111111111111111111111111111111111111111111111111111111111111' \
                 WHERE job_id = $1",
                &[&"case-daily"],
            )
            .await
            .expect("the digests reset");
    }
    let third = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(
        third.items_changed, 2,
        "a digest that no longer matches re-flags the item as changed"
    );
    let first_row = item(&pool, "submissions/a").await.expect("the row");
    assert_eq!(
        first_row.sequence, 2,
        "a changed digest advances the change sequence"
    );
    assert!(
        first_row.admitted_before,
        "a changed digest over an acknowledged row admits before"
    );
    assert_eq!(
        first_row.prior_run_id.as_deref(),
        Some("run-a"),
        "the prior hand-off's reference moves beside the row"
    );
}

/// When successive changed digests have no new destination reference,
/// staging keeps the last accepted reference in persistent state so a
/// crash and re-delivery carry the same fallback.
#[tokio::test]
async fn changed_staging_preserves_the_last_accepted_reference_for_recovery() {
    let pool = isolated().await.pool;
    let mut client = pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let ttl = Duration::from_secs(60);
    let lease = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    let now = SystemTime::now();

    store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("digest A stages")
    .expect("digest A is new");
    store::record_acknowledged(
        &mut client,
        "case-daily",
        "submissions/a",
        Some("run-a"),
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("digest A is acknowledged");

    let staged_b = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("digest B stages")
    .expect("digest B changed");
    assert_eq!(staged_b.prior_run_id.as_deref(), Some("run-a"));
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/a",
        "review.unavailable",
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("digest B is refused");

    let staged_c = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("digest C stages")
    .expect("digest C changed");
    assert_eq!(staged_c.prior_run_id.as_deref(), Some("run-a"));
    let pending = store::inspect_item(&client, "case-daily", "submissions/a")
        .await
        .expect("the pending row reads")
        .expect("the pending row exists");
    assert_eq!(
        pending.prior_run_id.as_deref(),
        Some("run-a"),
        "the staged fallback survives a crash"
    );

    let replay = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("digest C re-stages")
    .expect("pending digest C re-delivers");
    assert_eq!(
        replay.prior_run_id.as_deref(),
        Some("run-a"),
        "the crash retry carries the persisted fallback"
    );
}

/// A refusal records whether it answered the retry of a possibly admitted
/// hand-off, and no refusal clears an item's possibly-admitted mark.
#[tokio::test]
async fn a_refusal_sets_the_possibly_admitted_mark_and_never_clears_it() {
    let pool = isolated().await.pool;
    let mut client = pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let ttl = Duration::from_secs(60);
    let lease = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    let now = SystemTime::now();
    let digest_a = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let digest_b = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let mark =
        |record: Option<store::ItemRecord>| record.expect("the item row exists").admitted_before;

    // An accepted item whose revision is refused stays possibly admitted
    // even when the refusal itself is certain.
    store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        digest_a,
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("digest A stages")
    .expect("digest A is new");
    store::record_acknowledged(
        &mut client,
        "case-daily",
        "submissions/a",
        Some("run-a"),
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("digest A is acknowledged");
    let revision = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        digest_b,
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("digest B stages")
    .expect("digest B changed");
    assert!(revision.admitted_before);
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/a",
        "review.unavailable",
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the revision's refusal records");
    let accepted_then_refused = store::inspect_item(&client, "case-daily", "submissions/a")
        .await
        .expect("the row reads");
    assert!(
        mark(accepted_then_refused),
        "a certain refusal keeps an existing mark"
    );

    // A certain refusal of a first hand-off leaves the item unmarked.
    store::stage_item(
        &mut client,
        "case-daily",
        "submissions/b",
        digest_a,
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("item B stages")
    .expect("item B is new");
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/b",
        "review.unavailable",
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("item B's refusal records");
    let certain = store::inspect_item(&client, "case-daily", "submissions/b")
        .await
        .expect("the row reads");
    assert!(!mark(certain), "a certain first refusal is not marked");

    // A refusal that answers the retry of an uncertain hand-off marks the
    // item, and a later certain refusal of a reviewed retry keeps it.
    store::stage_item(
        &mut client,
        "case-daily",
        "submissions/c",
        digest_a,
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("item C stages")
    .expect("item C is new");
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/c",
        "review.unavailable",
        true,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("item C's uncertain refusal records");
    let uncertain = store::inspect_item(&client, "case-daily", "submissions/c")
        .await
        .expect("the row reads");
    assert!(mark(uncertain), "an uncertain refusal marks the item");
    let retry = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/c",
        digest_a,
        true,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("item C restages")
    .expect("the explicit rescan retries item C");
    assert!(retry.admitted_before, "the retry carries the mark");
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/c",
        "review.unavailable",
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("item C's certain refusal records");
    let still_marked = store::inspect_item(&client, "case-daily", "submissions/c")
        .await
        .expect("the row reads");
    assert!(
        mark(still_marked),
        "a certain refusal never clears the mark"
    );
}

#[tokio::test]
async fn receiver_identity_and_event_metadata_freeze_per_sequence() {
    let pool = isolated().await.pool;
    let mut client = pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let ttl = Duration::from_secs(60);
    let lease = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    let first_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let retry_time = first_time + Duration::from_secs(30);
    let changed_time = retry_time + Duration::from_secs(30);
    let digest_a = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let digest_b = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let first = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        digest_a,
        false,
        first_time,
        lease.token,
        ttl,
    )
    .await
    .expect("the first sequence stages")
    .expect("the item is new");
    store::bind_delivery_identity(
        &mut client,
        "case-daily",
        "submissions/a",
        &[0x11; 32],
        &[0x31; 32],
        first.delivery_attempt,
        false,
        lease.token,
        ttl,
    )
    .await
    .expect("the first receiver binds");
    assert!(matches!(
        store::bind_delivery_identity(
            &mut client,
            "case-daily",
            "submissions/a",
            &[0x22; 32],
            &[0x31; 32],
            2,
            false,
            lease.token,
            ttl,
        )
        .await,
        Err(store::StoreError::ReceiverIdentityChanged)
    ));
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/a",
        "event.invalid",
        false,
        first_time,
        lease.token,
        ttl,
    )
    .await
    .expect("the no-effect refusal records");
    let retry = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        digest_a,
        true,
        retry_time,
        lease.token,
        ttl,
    )
    .await
    .expect("the refused row restages")
    .expect("the explicit rescan retries it");
    assert_eq!(retry.event_time, first_time);
    assert_eq!(retry.delivery_attempt, 2);
    store::bind_delivery_identity(
        &mut client,
        "case-daily",
        "submissions/a",
        &[0x22; 32],
        &[0x32; 32],
        retry.delivery_attempt,
        true,
        lease.token,
        ttl,
    )
    .await
    .expect("a reviewed no-effect refusal can rebind");

    let changed = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        digest_b,
        false,
        changed_time,
        lease.token,
        ttl,
    )
    .await
    .expect("the changed digest stages")
    .expect("the digest is a new sequence");
    assert_eq!(changed.sequence, 2);
    assert_eq!(changed.event_time, changed_time);
    assert_eq!(changed.delivery_attempt, 1);
}

/// A rescan of a refused row clears the receiver and body identities its
/// refused attempt froze: that attempt was answered, so nothing is in
/// flight under them. A host that dies after staging the rescan leaves a
/// pending row with no identity, and the next pass binds the receiver it
/// selects then. Once bound, the retry is fenced to that receiver again.
#[tokio::test]
async fn a_rescan_of_a_refused_row_clears_the_identity_its_refused_attempt_froze() {
    let pool = isolated().await.pool;
    let mut client = pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let ttl = Duration::from_secs(60);
    let lease = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let first = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        digest,
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the first delivery stages")
    .expect("the item is new");
    store::bind_delivery_identity(
        &mut client,
        "case-daily",
        "submissions/a",
        &[0x11; 32],
        &[0x31; 32],
        first.delivery_attempt,
        false,
        lease.token,
        ttl,
    )
    .await
    .expect("the first receiver binds");
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/a",
        "event.invalid",
        true,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the refusal records the mark");
    let rescan = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        digest,
        true,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the refused row restages")
    .expect("the rescan retries it");
    assert!(rescan.admitted_before, "staging keeps the mark");

    // The rescan's host dies here. The next pass finds the row pending.
    let retry = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        digest,
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the pending row restages")
    .expect("the pending row retries");
    assert!(
        retry.receipt_uncertain,
        "the store cannot tell a death before sending from a lost answer"
    );
    store::bind_delivery_identity(
        &mut client,
        "case-daily",
        "submissions/a",
        &[0x22; 32],
        &[0x32; 32],
        retry.delivery_attempt,
        false,
        lease.token,
        ttl,
    )
    .await
    .expect("nothing was sent since the rescan staged, so the selected receiver binds");
    assert!(
        matches!(
            store::bind_delivery_identity(
                &mut client,
                "case-daily",
                "submissions/a",
                &[0x11; 32],
                &[0x32; 32],
                retry.delivery_attempt + 1,
                false,
                lease.token,
                ttl,
            )
            .await,
            Err(store::StoreError::ReceiverIdentityChanged)
        ),
        "once bound, the retry is fenced to that receiver again"
    );
}

/// A revised event whose answer was lost may have been admitted under the
/// receiver and body identities its sequence froze. A refusal of its retry
/// does not answer that event, so a rescan keeps both identities and stages
/// a fenced retry: only the same receiver and body bind, through any later
/// refusal. A changed digest starts a sequence with nothing frozen.
#[tokio::test]
async fn a_rescan_of_a_refused_retry_of_a_lost_revision_keeps_its_identities_frozen() {
    let pool = isolated().await.pool;
    let mut client = pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let ttl = Duration::from_secs(60);
    let lease = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let digest_a = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let digest_b = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let digest_c = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let stage = |digest: &'static str, retry_refused: bool| {
        let pool = pool.clone();
        async move {
            let mut client = pool.get().await.expect("a pooled client");
            store::stage_item(
                &mut client,
                "case-daily",
                "submissions/a",
                digest,
                retry_refused,
                now,
                lease.token,
                ttl,
            )
            .await
            .expect("the item stages")
            .expect("the item delivers")
        }
    };
    let bind = |receiver: [u8; 32], body: [u8; 32], attempt: i64, allow_rebind: bool| {
        let pool = pool.clone();
        async move {
            let mut client = pool.get().await.expect("a pooled client");
            store::bind_delivery_identity(
                &mut client,
                "case-daily",
                "submissions/a",
                &receiver,
                &body,
                attempt,
                allow_rebind,
                lease.token,
                ttl,
            )
            .await
        }
    };

    let registered = stage(digest_a, false).await;
    bind([0x11; 32], [0x31; 32], registered.delivery_attempt, false)
        .await
        .expect("the primary receiver binds");
    store::record_acknowledged(
        &mut client,
        "case-daily",
        "submissions/a",
        Some("run-a"),
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the registration is acknowledged");

    // The revised event's answer is lost, and its retry is refused.
    let revision = stage(digest_b, false).await;
    assert!(revision.admitted_before, "the edit is a revision");
    bind([0x22; 32], [0x32; 32], revision.delivery_attempt, false)
        .await
        .expect("the revised receiver binds");
    let retry = stage(digest_b, false).await;
    assert!(retry.receipt_uncertain);
    bind([0x22; 32], [0x32; 32], retry.delivery_attempt, false)
        .await
        .expect("the retry binds the same identities");
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/a",
        "event.invalid",
        retry.receipt_uncertain,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the refusal records");

    let preview = store::peek_item(&client, "case-daily", "submissions/a", digest_b, true, now)
        .await
        .expect("the preview reads")
        .expect("the preview retries the refused item");
    let rescan = stage(digest_b, true).await;
    assert!(
        preview.receipt_uncertain && rescan.receipt_uncertain,
        "the rescan is a fenced retry, and the preview agrees"
    );
    assert!(matches!(
        bind([0x33; 32], [0x32; 32], rescan.delivery_attempt, false).await,
        Err(store::StoreError::ReceiverIdentityChanged)
    ));
    assert!(matches!(
        bind([0x22; 32], [0x33; 32], rescan.delivery_attempt, false).await,
        Err(store::StoreError::CanonicalBodyIdentityChanged)
    ));
    bind([0x22; 32], [0x32; 32], rescan.delivery_attempt, false)
        .await
        .expect("the same receiver and body bind");

    // A certain refusal of the fenced retry keeps the identities frozen.
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/a",
        "event.invalid",
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the second refusal records");
    let again = stage(digest_b, true).await;
    assert!(again.receipt_uncertain);
    assert!(matches!(
        bind([0x33; 32], [0x32; 32], again.delivery_attempt, false).await,
        Err(store::StoreError::ReceiverIdentityChanged)
    ));

    // A changed digest is a new sequence and a new event: nothing is frozen.
    let edited = stage(digest_c, false).await;
    assert!(!edited.receipt_uncertain);
    bind([0x33; 32], [0x34; 32], edited.delivery_attempt, false)
        .await
        .expect("a new sequence binds the receiver selected for it");
}

#[tokio::test]
async fn a_delivery_attempt_at_i64_max_stops_without_wrapping_or_mutating_the_row() {
    let pool = isolated().await.pool;
    let mut client = pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let ttl = Duration::from_secs(60);
    let lease = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        digest,
        false,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the first delivery stages")
    .expect("the item is new");
    client
        .execute(
            "UPDATE adapter_job_items SET delivery_attempt = $3 \
             WHERE job_id = $1 AND item_key = $2",
            &[&"case-daily", &"submissions/a", &i64::MAX],
        )
        .await
        .expect("the boundary attempt installs");

    assert!(matches!(
        store::stage_item(
            &mut client,
            "case-daily",
            "submissions/a",
            digest,
            false,
            now + Duration::from_secs(1),
            lease.token,
            ttl,
        )
        .await,
        Err(store::StoreError::DeliveryAttemptExhausted)
    ));
    let row = client
        .query_one(
            "SELECT status, delivery_attempt FROM adapter_job_items \
             WHERE job_id = $1 AND item_key = $2",
            &[&"case-daily", &"submissions/a"],
        )
        .await
        .expect("the boundary row reads");
    assert_eq!(row.get::<_, &str>(0), "pending");
    assert_eq!(row.get::<_, i64>(1), i64::MAX);
}

#[tokio::test]
async fn file_item_identity_adopts_only_empty_state_and_fences_every_transition() {
    let pool = isolated().await.pool;
    let mut client = pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "file-daily")
        .await
        .expect("the state row exists");
    let ttl = Duration::from_secs(60);
    let lease = store::take_lease(&client, "file-daily", ttl, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    store::bind_item_identity(
        &mut client,
        "file-daily",
        Some(&[0x31; 32]),
        lease.token,
        ttl,
    )
    .await
    .expect("empty state adopts the row identity");
    store::bind_item_identity(
        &mut client,
        "file-daily",
        Some(&[0x31; 32]),
        lease.token,
        ttl,
    )
    .await
    .expect("the stable digest remains usable");
    for changed in [Some([0x32; 32]), None] {
        assert!(matches!(
            store::bind_item_identity(
                &mut client,
                "file-daily",
                changed.as_ref(),
                lease.token,
                ttl,
            )
            .await,
            Err(store::StoreError::ItemIdentityMigrationRequired)
        ));
    }

    store::ensure_state(&client, "http-daily")
        .await
        .expect("the non-row state exists");
    let raw_lease = store::take_lease(&client, "http-daily", ttl, Production)
        .await
        .expect("the raw lease answers")
        .expect("the raw lease grants");
    store::bind_item_identity(&mut client, "http-daily", None, raw_lease.token, ttl)
        .await
        .expect("an ordinary non-row job needs no identity migration");

    store::ensure_state(&client, "legacy-file")
        .await
        .expect("the legacy state exists");
    client
        .execute(
            "INSERT INTO adapter_job_items \
             (job_id, item_key, last_digest, sequence, status, first_seen, last_seen, \
              event_time, delivery_attempt, receiver_identity_known) \
             VALUES ('legacy-file', 'row/a', \
             'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', \
             1, 'acknowledged', now(), now(), now(), 1, true)",
            &[],
        )
        .await
        .expect("the legacy item inserts");
    let legacy_lease = store::take_lease(&client, "legacy-file", ttl, Production)
        .await
        .expect("the legacy lease answers")
        .expect("the legacy lease grants");
    assert!(matches!(
        store::bind_item_identity(
            &mut client,
            "legacy-file",
            Some(&[0x41; 32]),
            legacy_lease.token,
            ttl,
        )
        .await,
        Err(store::StoreError::ItemIdentityMigrationRequired)
    ));
}

/// The interval trigger and the schedule read the state row the pass
/// wrote, the shape the loop mode sleeps on.
#[tokio::test]
async fn the_loop_schedule_reads_the_pass_state() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    let destination = NullDestination::new();
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(report.stopped, None);
    let row = state(&pool, "case-daily").await;
    let state = trigger_state(&row);
    let now = SystemTime::now();
    let due = trigger::next_due(&program.job, &state, now, now)
        .expect("the job declares an interval trigger");
    assert!(
        due > Duration::ZERO && due <= Duration::from_secs(60),
        "the next pass is due within the one-minute delay, in {due:?}"
    );
    // Greedy is not the schedule's: a greedy trigger restarts on the
    // report, and the schedule stays at the declared delay.
    assert!(
        !program.job.triggers[0].greedy,
        "the fixture trigger is not greedy"
    );
}

fn trigger_state(row: &store::JobStateRow) -> JobState {
    JobState {
        position: row.position.clone(),
        projection_digest: row.projection_digest.clone(),
        lease_expires: row.lease_expires,
        last_pass_at: row.last_pass_at,
        last_pass_stop: row.last_pass_stop.clone(),
        last_rescan_at: row.last_rescan_at,
        rescan_active: row.rescan_active,
        idle_streak: u32::try_from(row.idle_streak.max(0)).unwrap_or(u32::MAX),
        error_streak: u32::try_from(row.error_streak.max(0)).unwrap_or(u32::MAX),
    }
}

/// The fixture job with one trigger replaced: the schedule tests read
/// the same job with the trigger options each case names.
fn job_with_trigger(trigger: Value) -> AdapterJob {
    let mut job: AdapterJob = serde_json::from_value(serde_json::json!({
        "apiVersion": registry_adapter_core::ADAPTER_JOB_API_VERSION,
        "kind": registry_adapter_core::ADAPTER_JOB_KIND,
        "job": {"id": "case-daily", "version": "1"},
        "source": {
            "pack": {"id": "case-api-pack", "version": "1",
                "digest": "sha256:678260a56715cba21db1f0687e5a2c5e5efb2ea0b8eea687b5f3ee8723c5f6c9"},
            "route": "submissions-page"
        },
        "destination": {
            "type": "signed-coordinator-event",
            "binding": "coordinator-test",
            "workflow": "case-ingestion",
            "trigger": "submitted",
            "source": "urn:registry-adapter:job:case-daily",
            "eventType": "org.example.case-submitted.v1",
            "dataSchema": "urn:example:schema:case-submitted:v1"
        },
        "projection": {"fields": ["id"]},
        "triggers": [trigger],
        "profile": {
            "pageDeadlineMilliseconds": 60000,
            "maximumResponseBytes": 65536,
            "maximumPageItems": 100,
            "maximumPageBytes": 65536,
            "maximumUpstreamCalls": 8,
            "read": {
                "maximumFileBytes": 1048576,
                "maximumRowBytes": 65536,
                "maximumFieldBytes": 65536,
                "maximumRowsPerPage": 100
            }
        }
    }))
    .expect("the schedule job parses");
    job.triggers = vec![serde_json::from_value(trigger).expect("the trigger parses")];
    job
}

/// The applied schema versions, in order.
async fn applied_versions(client: &impl deadpool_postgres::GenericClient) -> Vec<i64> {
    client
        .query(
            "SELECT version FROM adapter_job_schema_migrations ORDER BY version",
            &[],
        )
        .await
        .expect("the migration table reads")
        .into_iter()
        .map(|row| row.get::<_, i64>(0))
        .collect()
}

/// Whether the isolated schema holds the named table.
async fn table_present(pool: &Pool, table: &str) -> bool {
    let client = pool.get().await.expect("a pooled client");
    client
        .query_one("SELECT to_regclass($1) IS NOT NULL", &[&table])
        .await
        .expect("the catalog reads")
        .get(0)
}

/// Count rows in one of the fixed job-store tables named by the tests.
async fn table_rows(pool: &Pool, table: &str) -> i64 {
    assert!(
        matches!(
            table,
            "adapter_job_schema_migrations" | "adapter_job_state" | "adapter_job_items"
        ),
        "the test queries only a fixed job-store table"
    );
    let client = pool.get().await.expect("a pooled client");
    client
        .query_one(&format!("SELECT count(*) FROM {table}"), &[])
        .await
        .expect("the fixed job-store table reads")
        .get(0)
}

/// Install the first maintained store version exactly, so the command-level
/// upgrade test starts from a supported historical schema without copying its
/// SQL into the test.
async fn install_schema_100(pool: &Pool) {
    let client = pool.get().await.expect("a pooled client");
    client
        .batch_execute(
            "CREATE TABLE adapter_job_schema_migrations (\
             version bigint PRIMARY KEY CHECK (version > 0),\
             applied_at timestamptz NOT NULL)",
        )
        .await
        .expect("create the migration ledger");
    client
        .batch_execute(include_str!("../src/store/migrations/0100_job_items.sql"))
        .await
        .expect("apply maintained schema version 100");
    client
        .execute(
            "INSERT INTO adapter_job_schema_migrations(version, applied_at) VALUES (100, now())",
            &[],
        )
        .await
        .expect("record maintained schema version 100");
}

/// Install the last schema that predates receiver identity, for the migration
/// test proving an already-pending hand-off never silently binds a new target.
async fn install_schema_102(pool: &Pool) {
    install_schema_100(pool).await;
    let client = pool.get().await.expect("a pooled client");
    for (version, migration) in [
        (
            101_i64,
            include_str!("../src/store/migrations/0101_rescan_active.sql"),
        ),
        (
            102_i64,
            include_str!("../src/store/migrations/0102_held_items.sql"),
        ),
    ] {
        client
            .batch_execute(migration)
            .await
            .expect("the maintained historical migration applies");
        client
            .execute(
                "INSERT INTO adapter_job_schema_migrations(version, applied_at) VALUES ($1, now())",
                &[&version],
            )
            .await
            .expect("the historical schema version records");
    }
}

#[tokio::test]
async fn migration_keeps_a_legacy_pending_receiver_identity_unknown() {
    let isolated = unmigrated().await;
    install_schema_102(&isolated.pool).await;
    let mut client = isolated.pool.get().await.expect("a pooled client");
    let now = SystemTime::now();
    client
        .execute(
            "INSERT INTO adapter_job_items \
             (job_id, item_key, last_digest, sequence, status, first_seen, last_seen) \
             VALUES ('case-daily', 'submissions/a', \
             'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', \
             1, 'pending', $1, $1)",
            &[&now],
        )
        .await
        .expect("the legacy pending row inserts");
    store::migrate(&mut client)
        .await
        .expect("schema 103 migrates the legacy row");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let ttl = Duration::from_secs(60);
    let lease = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    assert!(matches!(
        store::bind_delivery_identity(
            &mut client,
            "case-daily",
            "submissions/a",
            &[0x11; 32],
            &[0x31; 32],
            2,
            false,
            lease.token,
            ttl,
        )
        .await,
        Err(store::StoreError::ReceiverIdentityUnknown)
    ));
}

/// Install the last schema that predates the possibly admitted revision
/// mark, for the migration test proving a refused revision stays fenced.
async fn install_schema_103(pool: &Pool) {
    install_schema_102(pool).await;
    let client = pool.get().await.expect("a pooled client");
    client
        .batch_execute(include_str!(
            "../src/store/migrations/0103_coordinator_delivery_identity.sql"
        ))
        .await
        .expect("apply maintained schema version 103");
    client
        .execute(
            "INSERT INTO adapter_job_schema_migrations(version, applied_at) VALUES (103, now())",
            &[],
        )
        .await
        .expect("record maintained schema version 103");
}

/// A refused revision written before store schema 104 cannot say whether its
/// refusal answered a revised event whose answer was lost, so the migration
/// keeps the receiver and body identities it froze: its rescan binds only
/// those. A refused first registration is marked possibly admitted only if
/// its retry was recorded. It never acquires the revised-event fence.
#[tokio::test]
async fn migration_keeps_a_legacy_refused_revision_fenced_to_its_frozen_receiver() {
    let isolated = unmigrated().await;
    install_schema_103(&isolated.pool).await;
    let mut client = isolated.pool.get().await.expect("a pooled client");
    let now = SystemTime::now();
    let digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let legacy = [
        (
            "submissions/revision",
            "refused",
            true,
            Some(vec![0x22_u8; 32]),
            2_i64,
        ),
        (
            "submissions/retried-registration",
            "refused",
            false,
            Some(vec![0x11; 32]),
            2,
        ),
        (
            "submissions/refused-registration",
            "refused",
            false,
            Some(vec![0x11; 32]),
            1,
        ),
        ("submissions/unbound", "refused", true, None, 2),
        (
            "submissions/pending",
            "pending",
            true,
            Some(vec![0x22; 32]),
            2,
        ),
    ];
    for (key, status, admitted_before, receiver, attempt) in &legacy {
        let body = receiver.as_ref().map(|_| vec![0x32_u8; 32]);
        client
            .execute(
                "INSERT INTO adapter_job_items \
                 (job_id, item_key, last_digest, sequence, status, admitted_before, \
                  first_seen, last_seen, event_time, delivery_attempt, \
                  receiver_identity, receiver_identity_known, \
                  canonical_body_identity, canonical_body_identity_known) \
                 VALUES ('case-daily', $1, $2, 2, $3, $4, $5, $5, $5, $6, $7, true, $8, true)",
                &[
                    key,
                    &digest,
                    status,
                    admitted_before,
                    &now,
                    attempt,
                    receiver,
                    &body,
                ],
            )
            .await
            .expect("the legacy row inserts");
    }
    store::migrate(&mut client)
        .await
        .expect("schema 104 migrates the legacy rows");
    let marked: Vec<String> = client
        .query(
            "SELECT item_key FROM adapter_job_items \
             WHERE revision_possibly_admitted ORDER BY item_key",
            &[],
        )
        .await
        .expect("the mark reads")
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(
        marked,
        vec!["submissions/revision".to_string()],
        "only the refused revision that froze a receiver is marked"
    );

    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let ttl = Duration::from_secs(60);
    let lease = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease answers")
        .expect("the lease grants");
    let changed_digest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    for (key, possibly_admitted) in [
        ("submissions/retried-registration", true),
        ("submissions/refused-registration", false),
    ] {
        let staged = store::stage_item(
            &mut client,
            "case-daily",
            key,
            changed_digest,
            false,
            now,
            lease.token,
            ttl,
        )
        .await
        .expect("the source change stages")
        .expect("the changed digest is considered");
        assert_eq!(staged.admitted_before, possibly_admitted, "{key}");
    }

    let rescan = store::stage_item(
        &mut client,
        "case-daily",
        "submissions/revision",
        digest,
        true,
        now,
        lease.token,
        ttl,
    )
    .await
    .expect("the item stages")
    .expect("the rescan retries the refused item");
    assert!(rescan.receipt_uncertain, "the rescan is a fenced retry");
    assert!(matches!(
        store::bind_delivery_identity(
            &mut client,
            "case-daily",
            "submissions/revision",
            &[0x33; 32],
            &[0x32; 32],
            rescan.delivery_attempt,
            false,
            lease.token,
            ttl,
        )
        .await,
        Err(store::StoreError::ReceiverIdentityChanged)
    ));
    store::bind_delivery_identity(
        &mut client,
        "case-daily",
        "submissions/revision",
        &[0x22; 32],
        &[0x32; 32],
        rescan.delivery_attempt,
        false,
        lease.token,
        ttl,
    )
    .await
    .expect("the frozen receiver and body bind");
}

/// A refused query names its SQLSTATE, so an operator can tell a missing
/// grant from a dropped connection without the driver's prose.
#[tokio::test]
async fn a_refused_store_query_names_its_sqlstate() {
    let isolated = isolated().await;
    let client = isolated.pool.get().await.expect("a pooled client");
    let error = client
        .batch_execute("SELECT 1 / 0")
        .await
        .expect_err("division by zero refuses");
    assert_eq!(store::StoreError::from(error).cause(), "sqlstate-22012");
}

/// Pending migrations and their version rows commit together in one
/// transaction under a transaction-scoped advisory lock: a failure rolls back
/// the whole migration transaction, leaves no version or column behind, holds
/// no advisory lock on the pooled connection, and retries whole.
#[tokio::test]
async fn a_failed_migration_records_no_version_and_retries_whole() {
    let isolated = unmigrated().await;
    let mut client = isolated.pool.get().await.expect("a pooled client");
    client
        .batch_execute(
            "CREATE TABLE adapter_job_schema_migrations (\
             version bigint PRIMARY KEY CHECK (version > 0),\
             applied_at timestamptz NOT NULL);\
             CREATE FUNCTION refuse_101() RETURNS trigger LANGUAGE plpgsql AS $$\
             BEGIN IF NEW.version = 101 THEN RAISE EXCEPTION 'refused for the test'; END IF; \
             RETURN NEW; END $$;\
             CREATE TRIGGER refuse_101 BEFORE INSERT ON adapter_job_schema_migrations \
             FOR EACH ROW EXECUTE FUNCTION refuse_101();",
        )
        .await
        .expect("the refusing trigger installs");
    store::migrate(&mut client)
        .await
        .expect_err("the version insert of 101 refuses");
    assert_eq!(applied_versions(&client).await, Vec::<i64>::new());
    let held_locks: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM pg_locks \
             WHERE pid = pg_backend_pid() AND locktype = 'advisory'",
            &[],
        )
        .await
        .expect("inspect advisory locks after failed migration")
        .get(0);
    assert_eq!(
        held_locks, 0,
        "a failed migration must leave no advisory lock held on the pooled connection"
    );
    let rescan_column: bool = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = 'adapter_job_state' \
             AND column_name = 'rescan_active')",
            &[],
        )
        .await
        .expect("the catalog reads")
        .get(0);
    assert!(
        !rescan_column,
        "a migration whose version row failed leaves none of its statements"
    );
    client
        .batch_execute("DROP TRIGGER refuse_101 ON adapter_job_schema_migrations")
        .await
        .expect("the trigger drops");
    store::migrate(&mut client)
        .await
        .expect("the retried migration applies whole");
    assert_eq!(
        applied_versions(&client).await,
        vec![100, 101, 102, 103, 104, 105]
    );
}

/// A migration that waits for a table lock makes every later query on that
/// table wait behind it, so the wait ends and the store is left as it was.
#[tokio::test]
async fn a_migration_stops_waiting_for_a_held_table_lock() {
    let isolated = isolated().await;
    let mut client = isolated.pool.get().await.expect("a pooled client");
    client
        .batch_execute(
            "DELETE FROM adapter_job_schema_migrations WHERE version = 105; \
             ALTER TABLE adapter_job_state DROP COLUMN last_pass_posture",
        )
        .await
        .expect("take the store back one version");
    let reader = connect(&isolated.url).await;
    reader
        .batch_execute("BEGIN; SELECT * FROM adapter_job_state")
        .await
        .expect("a long read holds the table");

    let error = tokio::time::timeout(Duration::from_secs(60), store::migrate(&mut client))
        .await
        .expect("the wait for the table lock is bounded")
        .expect_err("the table is held");
    assert_eq!(error.cause(), "sqlstate-55P03");
    assert_eq!(
        applied_versions(&client).await,
        vec![100, 101, 102, 103, 104]
    );

    reader.batch_execute("COMMIT").await.expect("the read ends");
    store::migrate(&mut client)
        .await
        .expect("the repeated migration applies");
    assert_eq!(
        applied_versions(&client).await,
        vec![100, 101, 102, 103, 104, 105]
    );
}

/// Migrating through a pooled connection uses a transaction-scoped advisory
/// lock (`pg_advisory_xact_lock`), so even when a migration future is dropped
/// mid-flight while the lock is held, the recycled pooled connection holds no
/// dangling session-level advisory lock and another connection can migrate.
#[tokio::test]
async fn cancelled_migration_leaves_no_advisory_lock_on_pooled_connection() {
    let isolated = unmigrated().await;
    let config = PgConfig::from_str(&isolated.url).expect("scoped test URL parses");
    let single_pool = Pool::builder(Manager::from_config(
        config,
        NoTls,
        ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        },
    ))
    .max_size(1)
    .build()
    .expect("build a one-connection runtime pool");

    let observer = connect(&isolated.url).await;
    observer
        .batch_execute(
            "CREATE TABLE adapter_job_schema_migrations (\
             version bigint PRIMARY KEY CHECK (version > 0),\
             applied_at timestamptz NOT NULL);\
             CREATE TABLE pause_gate (open boolean);\
             CREATE FUNCTION pause_100() RETURNS trigger LANGUAGE plpgsql AS $$\
             BEGIN IF NEW.version = 100 THEN PERFORM open FROM pause_gate; END IF; \
             RETURN NEW; END $$;\
             CREATE TRIGGER pause_100 BEFORE INSERT ON adapter_job_schema_migrations \
             FOR EACH ROW EXECUTE FUNCTION pause_100();",
        )
        .await
        .expect("install the pausing trigger");
    // The migration stays inside its transaction until this lock is released.
    observer
        .batch_execute("BEGIN; LOCK TABLE pause_gate IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("close the pause gate");

    // Pin the single backend's PID before starting the migration task.
    let pooled_pid: i32 = {
        let client = single_pool
            .get()
            .await
            .expect("borrow single pooled client");
        client
            .query_one("SELECT pg_backend_pid()", &[])
            .await
            .expect("read pooled backend pid")
            .get(0)
    };

    let migrate_pool = single_pool.clone();
    let migration = tokio::spawn(async move {
        let mut client = migrate_pool.get().await.expect("borrow pooled client");
        store::migrate(&mut client).await
    });

    // Wait until the migration transaction holds its advisory lock and reaches
    // the trigger pause, then cancel the task mid-flight.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let locked: i64 = observer
            .query_one(
                "SELECT count(*)::bigint FROM pg_locks \
                 WHERE pid = $1 AND locktype = 'advisory' AND granted",
                &[&pooled_pid],
            )
            .await
            .expect("observe migration advisory lock")
            .get(0);
        if locked > 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "migration task never acquired its advisory lock on pid {pooled_pid}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    migration.abort();
    assert!(migration
        .await
        .expect_err("cancelled migration task aborts")
        .is_cancelled());
    observer
        .batch_execute("COMMIT")
        .await
        .expect("open the pause gate");

    // Borrowing from the single-connection pool recycles or replaces the
    // backend after rollback; it must hold zero advisory locks.
    let recycled = single_pool
        .get()
        .await
        .expect("pool remains usable after cancelled migration");
    let held_locks: i64 = recycled
        .query_one(
            "SELECT count(*)::bigint FROM pg_locks \
             WHERE pid = pg_backend_pid() AND locktype = 'advisory'",
            &[],
        )
        .await
        .expect("check advisory locks on recycled pooled connection")
        .get(0);
    assert_eq!(
        held_locks, 0,
        "recycled pooled connection must hold no advisory lock after cancelled migration"
    );
    drop(recycled);

    observer
        .batch_execute("DROP TRIGGER pause_100 ON adapter_job_schema_migrations")
        .await
        .expect("remove pausing trigger");

    // A separate connection can now migrate cleanly without blocking on a
    // leaked lock from `single_pool`.
    let mut second = isolated
        .pool
        .get()
        .await
        .expect("borrow a separate connection");
    tokio::time::timeout(Duration::from_secs(5), store::migrate(&mut second))
        .await
        .expect("second connection must not block on a leaked migration lock")
        .expect("subsequent migration succeeds");
    assert_eq!(
        applied_versions(&second).await,
        vec![100, 101, 102, 103, 104, 105]
    );
}

/// The fixture's operator arguments for one command over the binary.
fn job_args(command: &str, fixture: &JobFixture, extra: &[&str]) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = vec![command.into(), fixture.job.clone().into()];
    if command != "status" {
        args.push("--pack".into());
        args.push(fixture.pack.clone().into());
    }
    args.push("--runtime".into());
    args.push(fixture.runtime.clone().into());
    args.extend(extra.iter().map(Into::into));
    args
}

/// The store bootstrap takes only the runtime artifact: no job, pack,
/// profile, project, source activation, or destination activation belongs to
/// this command.
fn init_store_args(fixture: &JobFixture) -> Vec<std::ffi::OsString> {
    vec![
        "init-store".into(),
        "--runtime".into(),
        fixture.runtime.clone().into(),
    ]
}

fn inspect_args(fixture: &JobFixture, key: &str) -> Vec<std::ffi::OsString> {
    vec![
        "inspect".into(),
        fixture.job.clone().into(),
        "--runtime".into(),
        fixture.runtime.clone().into(),
        "--key".into(),
        key.into(),
    ]
}

/// Add syntactically valid source and destination secret references to the
/// fixture runtime. The bootstrap test removes these variables from its child
/// process, while leaving the store reference available as `JOB_TEST_DB`.
fn add_unresolved_non_store_secrets(fixture: &JobFixture) {
    let mut runtime: Value =
        serde_json::from_slice(&std::fs::read(&fixture.runtime).expect("read the fixture runtime"))
            .expect("the fixture runtime is JSON");
    runtime["endpoints"][0]["credential"] = json!({
        "type": "basic",
        "usernameRef": "secret:env/JOB_UNRESOLVED_SOURCE_USERNAME",
        "passwordRef": "secret:env/JOB_UNRESOLVED_SOURCE_PASSWORD"
    });
    runtime["destinations"] = json!({
        "coordinator-test": {
            "type": "signed-coordinator-event",
            "baseUrl": "https://coordinator.example.invalid",
            "hmacSha256KeyRef": "secret:env/JOB_UNRESOLVED_DESTINATION_KEY",
            "attemptTimeoutMilliseconds": 3000
        }
    });
    std::fs::write(
        &fixture.runtime,
        serde_json::to_vec_pretty(&runtime).expect("render the fixture runtime"),
    )
    .expect("write the fixture runtime");
}

/// Store bootstrap is a complete command with only the runtime artifact. It
/// resolves the store reference, applies the maintained schema, and does not
/// resolve or act through source and destination bindings.
#[tokio::test]
async fn init_store_bootstraps_only_the_store_from_the_runtime_reference() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    add_unresolved_non_store_secrets(&fixture);
    let isolated = unmigrated().await;
    // The global output option affects only a dry-run pass; initialization
    // remains value-free just like status, inspect, and check.
    let mut arguments = init_store_args(&fixture);
    arguments.push("--show-values".into());
    let output = run_job_without_env(
        &isolated.url,
        arguments,
        &[
            "JOB_UNRESOLVED_SOURCE_USERNAME",
            "JOB_UNRESOLVED_SOURCE_PASSWORD",
            "JOB_UNRESOLVED_DESTINATION_KEY",
        ],
    )
    .await;
    assert!(
        output.status.success(),
        "init-store failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    job_fixture::assert_posture_logs(&output.stderr, "store initialization", None);
    assert!(
        fixture.double.requests().is_empty(),
        "store initialization never reads the source endpoint"
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("init-store prints JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(report["schemaVersion"], 105);
    assert_eq!(
        report
            .as_object()
            .expect("init-store prints an object")
            .len(),
        2,
        "the bootstrap report carries no runtime, source, destination, or secret material"
    );

    let client = isolated.pool.get().await.expect("a pooled client");
    assert_eq!(
        applied_versions(&client).await,
        vec![100, 101, 102, 103, 104, 105]
    );
    drop(client);
    for table in [
        "adapter_job_schema_migrations",
        "adapter_job_state",
        "adapter_job_items",
    ] {
        assert!(table_present(&isolated.pool, table).await, "{table} exists");
    }
    assert_eq!(table_rows(&isolated.pool, "adapter_job_state").await, 0);
    assert_eq!(table_rows(&isolated.pool, "adapter_job_items").await, 0);
}

/// Bootstrap is safe to repeat and advances an older supported store through
/// the same embedded migration sequence used by an operational pass.
#[tokio::test]
async fn init_store_repeats_unchanged_and_advances_a_supported_schema() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let current = unmigrated().await;
    let first = run_job(&current.url, init_store_args(&fixture)).await;
    assert!(
        first.status.success(),
        "first init-store failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let client = current.pool.get().await.expect("a pooled client");
    let before = client
        .query(
            "SELECT version, applied_at FROM adapter_job_schema_migrations ORDER BY version",
            &[],
        )
        .await
        .expect("read the first migration records")
        .into_iter()
        .map(|row| (row.get::<_, i64>(0), row.get::<_, SystemTime>(1)))
        .collect::<Vec<_>>();
    drop(client);
    let repeated = run_job(&current.url, init_store_args(&fixture)).await;
    assert!(
        repeated.status.success(),
        "repeated init-store failed: {}",
        String::from_utf8_lossy(&repeated.stderr)
    );
    let client = current.pool.get().await.expect("a pooled client");
    let after = client
        .query(
            "SELECT version, applied_at FROM adapter_job_schema_migrations ORDER BY version",
            &[],
        )
        .await
        .expect("read the repeated migration records")
        .into_iter()
        .map(|row| (row.get::<_, i64>(0), row.get::<_, SystemTime>(1)))
        .collect::<Vec<_>>();
    assert_eq!(after, before, "repeat records no migration twice");
    drop(client);

    let older = unmigrated().await;
    install_schema_100(&older.pool).await;
    let upgraded = run_job(&older.url, init_store_args(&fixture)).await;
    assert!(
        upgraded.status.success(),
        "supported schema upgrade failed: {}",
        String::from_utf8_lossy(&upgraded.stderr)
    );
    let client = older.pool.get().await.expect("a pooled client");
    assert_eq!(
        applied_versions(&client).await,
        vec![100, 101, 102, 103, 104, 105]
    );
    store::schema_current(&client)
        .await
        .expect("the upgraded schema is current");
    drop(client);
    assert_eq!(table_rows(&older.pool, "adapter_job_state").await, 0);
    assert_eq!(table_rows(&older.pool, "adapter_job_items").await, 0);
}

/// A future store belongs to the newer release. Bootstrap refuses it without
/// rewriting its migration ledger or creating job data.
#[tokio::test]
async fn init_store_refuses_a_future_schema_without_mutation() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let isolated = unmigrated().await;
    let initialized = run_job(&isolated.url, init_store_args(&fixture)).await;
    assert!(
        initialized.status.success(),
        "the current schema initializes"
    );
    let client = isolated.pool.get().await.expect("a pooled client");
    client
        .execute(
            "INSERT INTO adapter_job_schema_migrations(version, applied_at) VALUES (999, now())",
            &[],
        )
        .await
        .expect("record the future version");
    let before = applied_versions(&client).await;
    drop(client);

    let output = run_job(&isolated.url, init_store_args(&fixture)).await;
    assert!(!output.status.success(), "a future schema refuses");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("schema version 999") && stderr.contains("newer"),
        "the refusal names the incompatible future schema: {stderr}"
    );
    let client = isolated.pool.get().await.expect("a pooled client");
    assert_eq!(applied_versions(&client).await, before);
    drop(client);
    assert_eq!(table_rows(&isolated.pool, "adapter_job_state").await, 0);
    assert_eq!(table_rows(&isolated.pool, "adapter_job_items").await, 0);
}

/// After explicit bootstrap, all observational and preview commands work in
/// fresh processes without creating the absent job or item rows.
#[tokio::test]
async fn initialized_fresh_store_supports_status_inspect_and_dry_run_without_writes() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let isolated = unmigrated().await;
    let initialized = run_job(&isolated.url, init_store_args(&fixture)).await;
    assert!(
        initialized.status.success(),
        "init-store failed: {}",
        String::from_utf8_lossy(&initialized.stderr)
    );

    let status = run_job(&isolated.url, job_args("status", &fixture, &[])).await;
    assert!(
        status.status.success(),
        "fresh status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_report: Value = serde_json::from_slice(&status.stdout).expect("status prints JSON");
    assert_eq!(status_report["items"]["pending"], 0);
    assert_eq!(status_report["items"]["acknowledged"], 0);
    assert_eq!(status_report["items"]["refused"], 0);
    assert_eq!(status_report["items"]["held"], 0);
    assert_eq!(status_report["schedule"]["overdue"], false);

    let inspect = run_job(&isolated.url, inspect_args(&fixture, "submissions/missing")).await;
    assert!(
        inspect.status.success(),
        "fresh inspect failed: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let inspect_report: Value =
        serde_json::from_slice(&inspect.stdout).expect("inspect prints JSON");
    assert_eq!(inspect_report["found"], false);
    assert_eq!(inspect_report["key"], "submissions/missing");

    let preview = run_job(&isolated.url, job_args("pass", &fixture, &["--dry-run"])).await;
    assert!(
        preview.status.success(),
        "fresh dry run failed: {}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let preview_report: Value =
        serde_json::from_slice(&preview.stdout).expect("dry run prints JSON");
    assert_eq!(preview_report["dryRun"], true);
    assert_eq!(preview_report["itemsRead"], 2);
    assert_eq!(table_rows(&isolated.pool, "adapter_job_state").await, 0);
    assert_eq!(table_rows(&isolated.pool, "adapter_job_items").await, 0);
    let client = isolated.pool.get().await.expect("a pooled client");
    assert_eq!(
        applied_versions(&client).await,
        vec![100, 101, 102, 103, 104, 105]
    );
}

/// Status is a read: it reports a job with no state row and writes none.
#[tokio::test]
async fn status_reads_without_writing_the_state_row() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let isolated = isolated().await;
    let output = run_job(&isolated.url, job_args("status", &fixture, &[])).await;
    assert!(
        output.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let client = isolated.pool.get().await.expect("a pooled client");
    assert!(
        store::read_state(&client, "case-daily")
            .await
            .expect("the state row reads")
            .is_none(),
        "status wrote no state row"
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("status prints JSON");
    assert_eq!(
        report.pointer("/schedule/overdue"),
        Some(&json!(false)),
        "a never-run job is due now, not overdue"
    );
}

/// Once a job has run, status distinguishes an interval whose due time
/// passed from a fresh job whose first pass is merely due now.
#[tokio::test]
async fn status_reports_an_existing_late_job_overdue() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let isolated = isolated().await;
    let client = isolated.pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    client
        .execute(
            "UPDATE adapter_job_state SET last_pass_at = now() - interval '2 minutes' \
             WHERE job_id = 'case-daily'",
            &[],
        )
        .await
        .expect("the job becomes late");
    drop(client);

    let output = run_job(&isolated.url, job_args("status", &fixture, &[])).await;
    assert!(
        output.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("status prints JSON");
    assert_eq!(
        report.pointer("/schedule/overdue"),
        Some(&json!(true)),
        "the existing job is overdue after two minutes"
    );
}

/// Aggregate status names every hold without pretending it knows an
/// item's destination reference or offering an Adapter-side release.
#[tokio::test]
async fn status_explains_aggregate_holds_without_promising_release() {
    let fixture = JobFixture::start_direct_breg(
        vec![(200, reply_page())],
        "http://127.0.0.1:9",
        "http://127.0.0.1:9/token",
    )
    .await;
    let isolated = isolated().await;
    let client = isolated.pool.get().await.expect("a pooled client");
    for (key, code) in [
        ("submissions/a", "adapter.job.breg.idempotency.expired"),
        ("submissions/b", "adapter.job.breg.idempotency.expired"),
        ("submissions/c", "adapter.job.breg-receipt-horizon"),
        ("submissions/d", "adapter.job.rabbitmq-event-changed"),
    ] {
        client
            .execute(
                "INSERT INTO adapter_job_items \
                 (job_id, item_key, last_digest, sequence, status, code, run_id, prior_run_id, \
                  admitted_before, first_seen, last_seen, event_time, delivery_attempt, \
                  receiver_identity_known) \
                 VALUES ('case-daily', $1, $2, 1, 'held', $3, NULL, NULL, true, now(), now(), \
                         now(), 1, true)",
                &[&key, &format!("sha256:{}", "0".repeat(64)), &code],
            )
            .await
            .expect("the value-free held row inserts");
    }
    drop(client);

    let output = run_job(&isolated.url, job_args("status", &fixture, &[])).await;
    assert!(
        output.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("status prints JSON");
    assert_eq!(report.pointer("/items/held"), Some(&json!(4)));
    assert_eq!(
        report.pointer("/holdsByCode/adapter.job.breg.idempotency.expired"),
        Some(&json!(2))
    );
    assert_eq!(
        report.pointer("/holdsByCode/adapter.job.breg-receipt-horizon"),
        Some(&json!(1))
    );
    assert_eq!(
        report.pointer("/holdsByCode/adapter.job.rabbitmq-event-changed"),
        Some(&json!(1))
    );
    let guidance = report["holdGuidance"]
        .as_array()
        .expect("status prints aggregate hold guidance");
    assert_eq!(guidance.len(), 3);
    for (code, count, owner) in [
        ("adapter.job.breg.idempotency.expired", 2, "breg"),
        ("adapter.job.breg-receipt-horizon", 1, "breg"),
        ("adapter.job.rabbitmq-event-changed", 1, "broker-operator"),
    ] {
        let item = guidance
            .iter()
            .find(|item| item["code"] == code)
            .unwrap_or_else(|| panic!("status explains {code}"));
        assert_eq!(item["count"], count);
        assert_eq!(item["actionOwner"], owner);
        assert_eq!(item["destinationReference"], Value::Null);
        let action = item["nextAction"]
            .as_str()
            .expect("the aggregate guidance names an action");
        assert!(action.contains("Use inspect on each held item"));
        assert!(!action.contains("referenced"));
        assert!(!action.contains("retry"));
        if code == "adapter.job.rabbitmq-event-changed" {
            assert!(action.contains("destination's own authority"));
            assert!(action.contains("broker operator"));
            assert!(action.contains("under approved broker policy"));
            assert!(action.contains("publisher/source operator"));
            assert!(action.contains("legitimate future work"));
            assert!(action.contains("Do not rekey uncertain or already accepted work"));
            assert!(action.contains("Publishing a new message ID alone does not clear"));
            assert!(action.contains("Adapter keeps the row held"));
            assert!(action.contains("does not acknowledge or release it"));
            assert!(action.contains("can block later messages at the queue head"));
            assert!(!action.contains("remains head-blocking"));
        } else {
            assert!(action.contains("under BReg's own authority"));
            assert!(action.contains("keeps held items held"));
            assert!(action.contains("unchanged rescans skip them"));
        }
    }
}

/// Inspect derives recovery ownership from the authored destination and
/// prints only the stored destination reference plus static guidance.
#[tokio::test]
async fn inspect_explains_direct_and_coordinator_holds_without_item_values() {
    let coordinator = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let direct = JobFixture::start_direct_breg(
        vec![(200, reply_page())],
        "http://127.0.0.1:9",
        "http://127.0.0.1:9/token",
    )
    .await;

    for (fixture, code, run_id, prior_run_id, owner, reference, authority) in [
        (
            &direct,
            "adapter.job.breg.idempotency.expired",
            Some("proposal-a"),
            None,
            "breg",
            Some("proposal-a"),
            "BReg's own authority",
        ),
        (
            &direct,
            "adapter.job.breg-receipt-horizon",
            None,
            None,
            "breg",
            None,
            "BReg's own authority",
        ),
        // A revision of an item whose only BReg answers were a lost one
        // and a refusal: possibly admitted, with no reference to name.
        (
            &direct,
            "adapter.job.revised-item",
            None,
            None,
            "breg",
            None,
            "BReg's own authority",
        ),
        (
            &coordinator,
            "adapter.job.revised-item",
            None,
            Some("run-a"),
            "coordinator",
            Some("run-a"),
            "Coordinator's own authority",
        ),
    ] {
        let isolated = isolated().await;
        let client = isolated.pool.get().await.expect("a pooled client");
        client
            .execute(
                "INSERT INTO adapter_job_items \
                 (job_id, item_key, last_digest, sequence, status, code, run_id, prior_run_id, \
                  admitted_before, first_seen, last_seen, event_time, delivery_attempt, \
                  receiver_identity_known) \
                 VALUES ('case-daily', 'submissions/a', $1, 2, 'held', $2, $3, $4, true, \
                         now(), now(), now(), 1, true)",
                &[
                    &format!("sha256:{}", "0".repeat(64)),
                    &code,
                    &run_id,
                    &prior_run_id,
                ],
            )
            .await
            .expect("the value-free held row inserts");
        drop(client);
        let output = run_job(
            &isolated.url,
            vec![
                "inspect".into(),
                fixture.job.clone().into(),
                "--runtime".into(),
                fixture.runtime.clone().into(),
                "--key".into(),
                "submissions/a".into(),
            ],
        )
        .await;
        assert!(
            output.status.success(),
            "inspect failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).expect("inspect prints JSON");
        assert_eq!(report.pointer("/item/hold/code"), Some(&json!(code)));
        assert_eq!(
            report.pointer("/item/hold/destinationReference"),
            Some(&json!(reference))
        );
        assert_eq!(
            report.pointer("/item/hold/actionOwner"),
            Some(&json!(owner))
        );
        let action = report
            .pointer("/item/hold/nextAction")
            .and_then(Value::as_str)
            .filter(|action| !action.is_empty())
            .expect("inspect names an operator action");
        assert!(action.contains(authority));
        assert!(action.contains("keeps this item held"));
        assert!(action.contains("unchanged rescans skip it"));
        assert!(!action.contains("retry"));
        if reference.is_none() {
            assert!(action.contains("No destination reference is established"));
            assert!(action.contains("admission"));
            assert!(action.contains("idempotency records"));
        }
        let rendered = serde_json::to_string(&report).expect("the report renders");
        assert!(!rendered.contains("never-projected"));
        assert!(!rendered.contains("mark-accepted"));
    }
}

/// A dry run never migrates: an unmigrated store refuses it with the
/// migration named, and the store stays untouched.
#[tokio::test]
async fn a_dry_run_refuses_an_unmigrated_store_without_migrating_it() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Rescan(3600),
    )
    .await;
    let isolated = unmigrated().await;
    for command in ["pass", "rescan"] {
        let output = run_job(&isolated.url, job_args(command, &fixture, &["--dry-run"])).await;
        assert!(!output.status.success(), "{command} --dry-run refused");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("init-store"),
            "{command} --dry-run names the store bootstrap: {stderr}"
        );
    }
    assert!(
        !table_present(&isolated.pool, "adapter_job_schema_migrations").await,
        "the dry run created no migration table"
    );
    assert!(!table_present(&isolated.pool, "adapter_job_state").await);
}

/// Status and inspect remain reads on an uninitialized store. They refuse
/// with the explicit bootstrap recovery and create no migration or job table.
#[tokio::test]
async fn status_and_inspect_name_init_store_without_bootstrapping() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let isolated = unmigrated().await;
    for (command, args) in [
        ("status", job_args("status", &fixture, &[])),
        ("inspect", inspect_args(&fixture, "submissions/missing")),
    ] {
        let output = run_job(&isolated.url, args).await;
        assert!(!output.status.success(), "uninitialized {command} refuses");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("init-store"),
            "{command} names the store bootstrap: {stderr}"
        );
    }
    for table in [
        "adapter_job_schema_migrations",
        "adapter_job_state",
        "adapter_job_items",
    ] {
        assert!(
            !table_present(&isolated.pool, table).await,
            "{table} was not created by an observational command"
        );
    }
}

/// A dry run refuses a store behind this release's schema, and runs
/// over a current one.
#[tokio::test]
async fn a_dry_run_reads_only_a_store_at_this_release_schema() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let isolated = isolated().await;
    let output = run_job(&isolated.url, job_args("pass", &fixture, &["--dry-run"])).await;
    assert!(
        output.status.success(),
        "a dry run over a current store runs: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let client = isolated.pool.get().await.expect("a pooled client");
    client
        .batch_execute("DELETE FROM adapter_job_schema_migrations WHERE version = 105")
        .await
        .expect("the version row deletes");
    let output = run_job(&isolated.url, job_args("pass", &fixture, &["--dry-run"])).await;
    assert!(
        !output.status.success(),
        "a store behind the release refuses"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("init-store"),
        "the refusal names the store bootstrap: {stderr}"
    );
    assert_eq!(
        applied_versions(&client).await,
        vec![100, 101, 102, 103, 104],
        "the dry run applied nothing"
    );
}

/// An operator rescan never moves the traversal of a pass that holds
/// the lease.
#[tokio::test]
async fn a_rescan_refuses_while_a_pass_holds_the_lease() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page())],
        job_fixture::Edits::Rescan(3600),
    )
    .await;
    let isolated = isolated().await;
    let client = isolated.pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    client
        .batch_execute(
            "UPDATE adapter_job_state SET rescan_active = true, last_rescan_at = now(), \
             position = '\"page-2\"'::jsonb WHERE job_id = 'case-daily'",
        )
        .await
        .expect("the traversal is in progress");
    store::take_lease(&client, "case-daily", Duration::from_secs(600), Production)
        .await
        .expect("the lease writes")
        .expect("the lease grants");
    let before = state(&isolated.pool, "case-daily").await;
    let output = run_job(
        &isolated.url,
        job_args(
            "rescan",
            &fixture,
            &["--fixture", "--fixture-url", "http://127.0.0.1:9/"],
        ),
    )
    .await;
    assert!(!output.status.success(), "the rescan refused");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("lease"),
        "the refusal names the lease: {stderr}"
    );
    let after = state(&isolated.pool, "case-daily").await;
    assert!(after.rescan_active, "the traversal stays active");
    assert_eq!(after.last_rescan_at, before.last_rescan_at);
    assert_eq!(after.position, before.position);
    assert_eq!(after.lease_expires, before.lease_expires);
}

/// Recording an answer for a row that is not there refuses, inside the
/// same transaction as the lease renewal.
#[tokio::test]
async fn recording_an_answer_for_a_missing_row_refuses() {
    let isolated = isolated().await;
    let mut client = isolated.pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let leased = store::take_lease(&client, "case-daily", Duration::from_secs(600), Production)
        .await
        .expect("the lease writes")
        .expect("the lease grants");
    let ttl = Duration::from_secs(600);
    store::record_acknowledged(
        &mut client,
        "case-daily",
        "submissions/missing",
        Some("run-1"),
        SystemTime::now(),
        leased.token,
        ttl,
    )
    .await
    .expect_err("an acknowledgement for a missing row refuses");
    store::record_refused(
        &mut client,
        "case-daily",
        "submissions/missing",
        "schema.required",
        false,
        SystemTime::now(),
        leased.token,
        ttl,
    )
    .await
    .expect_err("a refusal for a missing row refuses");
}

/// A lease a newer grant replaced fences every write: the old holder's
/// token refuses on stage, record, complete, and stop, and the new
/// holder's token writes.
#[tokio::test]
async fn a_stale_lease_epoch_refuses_every_fenced_write() {
    let isolated = isolated().await;
    let mut client = isolated.pool.get().await.expect("a pooled client");
    let ttl = Duration::from_secs(600);
    store::ensure_state(&client, "case-daily")
        .await
        .expect("the state row exists");
    let first = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease writes")
        .expect("the first lease grants");
    client
        .batch_execute(
            "UPDATE adapter_job_state SET lease_expires = now() - interval '1 second' \
             WHERE job_id = 'case-daily'",
        )
        .await
        .expect("the first lease expires");
    let second = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .expect("the lease writes")
        .expect("the second lease grants");
    assert_ne!(first.token, second.token);
    let digest = format!("sha256:{}", "a".repeat(64));
    store::stage_item(
        &mut client,
        "case-daily",
        "submissions/a",
        &digest,
        false,
        SystemTime::now(),
        second.token,
        ttl,
    )
    .await
    .expect("the current holder stages")
    .expect("a new item delivers");
    let stale = first.token;
    let lost = |result: Result<(), store::StoreError>, what: &str| match result {
        Err(store::StoreError::LeaseLost) => {}
        other => panic!("{what} under a stale epoch refuses as a lost lease: {other:?}"),
    };
    match store::stage_item(
        &mut client,
        "case-daily",
        "submissions/b",
        &digest,
        false,
        SystemTime::now(),
        stale,
        ttl,
    )
    .await
    {
        Err(store::StoreError::LeaseLost) => {}
        other => panic!("stage under a stale epoch refuses as a lost lease: {other:?}"),
    }
    lost(
        store::record_acknowledged(
            &mut client,
            "case-daily",
            "submissions/a",
            Some("run-1"),
            SystemTime::now(),
            stale,
            ttl,
        )
        .await,
        "record_acknowledged",
    );
    lost(
        store::record_refused(
            &mut client,
            "case-daily",
            "submissions/a",
            "schema.required",
            false,
            SystemTime::now(),
            stale,
            ttl,
        )
        .await,
        "record_refused",
    );
    lost(
        store::record_held(
            &mut client,
            "case-daily",
            "submissions/a",
            "adapter.job.breg.idempotency.expired",
            None,
            SystemTime::now(),
            stale,
            ttl,
        )
        .await,
        "record_held",
    );
    lost(
        store::complete_pass(
            &client,
            "case-daily",
            stale,
            None,
            false,
            store::RescanProgress::None,
            store::PassFinished {
                at: SystemTime::now(),
                posture: registry_platform_config::Posture::Production,
            },
        )
        .await,
        "complete_pass",
    );
    lost(
        store::stop_pass(
            &client,
            "case-daily",
            stale,
            "lease-held",
            store::PassFinished {
                at: SystemTime::now(),
                posture: registry_platform_config::Posture::Production,
            },
        )
        .await,
        "stop_pass",
    );
    let row = item(&isolated.pool, "submissions/a")
        .await
        .expect("the staged row");
    assert_eq!(row.status, ItemStatus::Pending, "no stale write landed");
    store::record_acknowledged(
        &mut client,
        "case-daily",
        "submissions/a",
        Some("run-1"),
        SystemTime::now(),
        second.token,
        ttl,
    )
    .await
    .expect("the current holder records");
    store::complete_pass(
        &client,
        "case-daily",
        second.token,
        None,
        false,
        store::RescanProgress::None,
        store::PassFinished {
            at: SystemTime::now(),
            posture: registry_platform_config::Posture::Production,
        },
    )
    .await
    .expect("the current holder completes");
}

/// Take the lease on a fresh state row, for the position tests.
async fn leased(client: &deadpool_postgres::Object) -> i64 {
    store::ensure_state(client, "case-daily")
        .await
        .expect("the state row exists");
    store::take_lease(client, "case-daily", Duration::from_secs(600), Production)
        .await
        .expect("the lease writes")
        .expect("the lease grants")
        .token
}

/// The position bound is the engine's compact one: a cursor the engine
/// accepted saves even when PostgreSQL's jsonb text of it runs longer.
#[tokio::test]
async fn a_position_within_the_engine_bound_saves_whatever_its_jsonb_text_length() {
    let isolated = isolated().await;
    let client = isolated.pool.get().await.expect("a pooled client");
    let token = leased(&client).await;
    let members: serde_json::Map<String, Value> = (0..220)
        .map(|index| (format!("k{index:03}"), json!(0)))
        .collect();
    let position = Value::Object(members);
    let compact = serde_json::to_vec(&position).expect("renders").len();
    assert!(
        compact <= registry_adapter_core::MAXIMUM_NEXT_BYTES,
        "the cursor is within the engine bound: {compact}"
    );
    store::complete_pass(
        &client,
        "case-daily",
        token,
        Some(&position),
        false,
        store::RescanProgress::None,
        store::PassFinished {
            at: SystemTime::now(),
            posture: registry_platform_config::Posture::Production,
        },
    )
    .await
    .expect("a cursor within the engine bound saves");
    assert_eq!(
        state(&isolated.pool, "case-daily").await.position,
        Some(position)
    );
}

/// A position over the engine bound refuses under its own error.
#[tokio::test]
async fn a_position_over_the_engine_bound_refuses() {
    let isolated = isolated().await;
    let client = isolated.pool.get().await.expect("a pooled client");
    let token = leased(&client).await;
    let position = json!("p".repeat(2100));
    match store::complete_pass(
        &client,
        "case-daily",
        token,
        Some(&position),
        false,
        store::RescanProgress::None,
        store::PassFinished {
            at: SystemTime::now(),
            posture: registry_platform_config::Posture::Production,
        },
    )
    .await
    {
        Err(store::StoreError::PositionBound { .. }) => {}
        other => panic!("an over-bound cursor refuses under its own error: {other:?}"),
    }
    assert_eq!(state(&isolated.pool, "case-daily").await.position, None);
}

/// A destination that replaces the pass's lease while it answers, then
/// stops the pass: the stop can no longer be recorded.
struct LeaseStealer {
    pool: Pool,
}

impl JobDestination for LeaseStealer {
    fn deliver<'a>(
        &'a self,
        _job: &'a JobIdentity,
        _item: &'a DeliverableItem,
    ) -> Pin<Box<dyn Future<Output = HandOffOutcome> + Send + 'a>> {
        Box::pin(async move {
            let client = self.pool.get().await.expect("a pooled client");
            client
                .batch_execute(
                    "UPDATE adapter_job_state SET lease_epoch = lease_epoch + 1 \
                     WHERE job_id = 'case-daily'",
                )
                .await
                .expect("the lease is replaced");
            HandOffOutcome::StopPass {
                code: "auth.rejected".to_string(),
            }
        })
    }
}

/// A stop the store refuses to record is reported, never dropped.
#[tokio::test]
async fn a_stop_the_store_cannot_record_is_reported() {
    let (fixture, pool) = pass_fixture().await;
    let program = compile(&fixture).await;
    let destination = LeaseStealer { pool: pool.clone() };
    let report = run_pass(&pool, &program, &destination, options(20)).await;
    assert_eq!(
        report.stopped,
        Some(StopReason::DestinationStop {
            code: "auth.rejected".to_string()
        })
    );
    let failure = report
        .stop_record_failure
        .expect("the unrecorded stop is reported");
    assert!(
        failure.contains("lease"),
        "the failure names its cause: {failure}"
    );
}

/// A destination answer the item table cannot hold stops the pass under
/// the invalid-answer code, and the stop is recorded.
#[tokio::test]
async fn an_answer_code_over_its_bound_stops_under_the_invalid_answer_code() {
    for outcome in [
        refused(&"x".repeat(300)),
        refused(""),
        HandOffOutcome::StopPass {
            code: "y".repeat(300),
        },
        held(&"z".repeat(300), None),
        held(
            "adapter.job.breg.idempotency.expired",
            Some(&"r".repeat(300)),
        ),
        acknowledged(&"r".repeat(300)),
    ] {
        let (fixture, pool) = pass_fixture().await;
        let program = compile(&fixture).await;
        let destination = ScriptedDestination::script(vec![outcome.clone()]);
        let report = run_pass(&pool, &program, &destination, options(20)).await;
        let invalid = registry_adapter_job::destination::DESTINATION_ANSWER_INVALID;
        assert_eq!(
            report.stopped,
            Some(StopReason::DestinationStop {
                code: invalid.to_string()
            }),
            "{outcome:?} stops under the invalid-answer code"
        );
        assert_eq!(report.stop_record_failure, None);
        let row = state(&pool, "case-daily").await;
        assert_eq!(
            row.last_pass_stop.as_deref(),
            Some(format!("destination-stop:{invalid}").as_str())
        );
        assert_eq!(row.lease_expires, None, "the stop released the lease");
        assert_eq!(
            item(&pool, "submissions/a").await.map(|row| row.status),
            Some(ItemStatus::Pending),
            "the item stays pending for the next pass"
        );
    }
}

/// Status can warn on the last day of BReg's declared receipt horizon and
/// distinguish rows already past it, without reading or storing a payload.
#[tokio::test]
async fn pending_receipt_horizon_counts_are_bounded_and_value_free() {
    let isolated = isolated().await;
    let client = isolated.pool.get().await.expect("a pooled client");
    store::ensure_state(&client, "receipt-job")
        .await
        .expect("the state row exists");
    let now = UNIX_EPOCH + Duration::from_secs(20 * 86_400);
    // The horizon counts from the sequence's event time, so a revision of an
    // old key is fresh while its first sighting is long past.
    for (key, age, first_age) in [
        ("near", 6 * 86_400 + 43_200, 6 * 86_400 + 43_200),
        ("expired", 8 * 86_400, 8 * 86_400),
        ("fresh", 2 * 86_400, 2 * 86_400),
        ("revised", 2 * 86_400, 15 * 86_400),
        ("revised-near", 6 * 86_400 + 43_200, 15 * 86_400),
    ] {
        let event_time = now - Duration::from_secs(age);
        let first_seen = now - Duration::from_secs(first_age);
        client
            .execute(
                "INSERT INTO adapter_job_items \
                 (job_id, item_key, last_digest, sequence, status, first_seen, last_seen, \
                  event_time, delivery_attempt, receiver_identity_known) \
                 VALUES ('receipt-job', $1, $2, 1, 'pending', $3, $4, $4, 1, true)",
                &[
                    &key,
                    &format!("sha256:{}", "0".repeat(64)),
                    &first_seen,
                    &event_time,
                ],
            )
            .await
            .expect("the pending row inserts");
    }
    let counts = store::receipt_horizon_counts(&client, "receipt-job", now, 7)
        .await
        .expect("the horizon counts read");
    assert_eq!(counts.nearing, 2);
    assert_eq!(counts.expired, 1);
}

/// The owned synthetic operator journey: the default command runs one page,
/// while `pass --loop` honours its initial and fixed delays from PostgreSQL
/// state, runs a second page, and accepts SIGINT while waiting without any
/// later source read or destination hand-off.
#[tokio::test]
async fn actual_cli_interval_loop_runs_two_persisted_passes_and_stops_cleanly() {
    // First hold the default: absent --loop, one child runs one bounded page
    // even though the source has another page available.
    let bounded_fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page()), (200, reply_page_end())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let bounded_store = isolated().await;
    let bounded_receiver = FixtureReceiver::start(vec![
        Scripted::Acknowledge {
            run_id: Some("bounded-a".to_string()),
        },
        Scripted::Acknowledge {
            run_id: Some("bounded-b".to_string()),
        },
    ])
    .await;
    let bounded = run_job(
        &bounded_store.url,
        fixture_pass_args(&bounded_fixture, &bounded_receiver),
    )
    .await;
    assert_value_free_output("bounded pass", &bounded);
    assert!(bounded.status.success(), "the bounded pass failed");
    let bounded_report: Value =
        serde_json::from_slice(&bounded.stdout).expect("the bounded pass prints one JSON report");
    assert_eq!(bounded_report["itemsRead"], 2);
    assert_eq!(
        bounded_fixture.double.requests().len(),
        1,
        "the default pass reads exactly one page"
    );
    assert_eq!(bounded_receiver.requests().len(), 2);

    // Then run the actual long-lived operator command on a fresh store. Two
    // distinct pages make both scheduled passes externally observable.
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page()), (200, reply_page_end())],
        job_fixture::Edits::Ordered,
    )
    .await;
    set_acceptance_interval(&fixture);
    let isolated = isolated().await;
    let receiver = FixtureReceiver::start(vec![
        Scripted::Acknowledge {
            run_id: Some("loop-a".to_string()),
        },
        Scripted::Acknowledge {
            run_id: Some("loop-b".to_string()),
        },
        Scripted::Acknowledge {
            run_id: Some("loop-c".to_string()),
        },
    ])
    .await;
    let mut args = fixture_pass_args(&fixture, &receiver);
    args.push("--loop".into());
    let child_started = SystemTime::now();
    let mut child = ManagedChild::spawn(&isolated.url, args);

    let first = wait_for_persisted_pass(&mut child, &isolated.pool, None).await;
    assert!(
        first.duration_since(child_started).unwrap_or_default() >= Duration::from_secs(1),
        "the first pass cannot precede the declared one-second initial delay"
    );
    assert_eq!(fixture.double.requests().len(), 1);
    assert_eq!(receiver.requests().len(), 2);

    let second = wait_for_persisted_pass(&mut child, &isolated.pool, Some(first)).await;
    assert!(
        second.duration_since(first).unwrap_or_default() >= Duration::from_secs(3),
        "the second pass cannot precede the declared three-second fixed delay"
    );
    assert_eq!(fixture.double.requests().len(), 2);
    assert_eq!(receiver.requests().len(), 3);
    assert_eq!(state(&isolated.pool, "case-daily").await.position, None);

    // The persisted completion precedes the process returning to its wait.
    // Give that short control path room, then interrupt well inside the next
    // three-second delay. This avoids any startup or pass-duration upper bound.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(fixture.double.requests().len(), 2);
    assert_eq!(receiver.requests().len(), 3);
    child.interrupt();
    wait_for_clean_exit(&mut child).await;
    let loop_output = child.output();
    assert_value_free_output("interval loop", &loop_output);
    assert!(
        loop_output.status.success(),
        "SIGINT during the interval wait was not a clean exit"
    );

    let source_effects = fixture.double.requests().len();
    let destination_effects = receiver.requests().len();
    let persisted_after_exit = state(&isolated.pool, "case-daily").await.last_pass_at;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(fixture.double.requests().len(), source_effects);
    assert_eq!(receiver.requests().len(), destination_effects);
    assert_eq!(
        state(&isolated.pool, "case-daily").await.last_pass_at,
        persisted_after_exit,
        "the exited child creates no later persisted pass"
    );

    // Observational commands read the persisted outcome without source
    // fields, values, or the source-only secret marker.
    let status = run_job(&isolated.url, job_args("status", &fixture, &[])).await;
    assert!(status.status.success(), "status reads the loop's store");
    assert_value_free_output("status", &status);
    let status_report: Value =
        serde_json::from_slice(&status.stdout).expect("status prints one JSON report");
    assert_eq!(status_report["items"]["acknowledged"], 3);

    let inspect = run_job(&isolated.url, inspect_args(&fixture, "submissions/a")).await;
    assert!(inspect.status.success(), "inspect reads the loop's item");
    assert_value_free_output("inspect", &inspect);
    let inspect_report: Value =
        serde_json::from_slice(&inspect.stdout).expect("inspect prints one JSON report");
    assert_eq!(inspect_report["found"], true);
    assert_eq!(inspect_report["item"]["key"], "submissions/a");
    assert_eq!(inspect_report["item"]["status"], "acknowledged");
}

/// The signal a service manager sends (SIGTERM) stops the loop as cleanly
/// as Ctrl+C: exit 0, no further source read or hand-off.
#[tokio::test]
async fn actual_cli_interval_loop_stops_cleanly_on_sigterm_while_waiting() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page()), (200, reply_page_end())],
        job_fixture::Edits::Ordered,
    )
    .await;
    set_acceptance_interval(&fixture);
    let isolated = isolated().await;
    let receiver = FixtureReceiver::start(vec![
        Scripted::Acknowledge {
            run_id: Some("term-a".to_string()),
        },
        Scripted::Acknowledge {
            run_id: Some("term-b".to_string()),
        },
    ])
    .await;
    let mut args = fixture_pass_args(&fixture, &receiver);
    args.push("--loop".into());
    let mut child = ManagedChild::spawn(&isolated.url, args);
    wait_for_persisted_pass(&mut child, &isolated.pool, None).await;
    // Well inside the next three-second delay.
    tokio::time::sleep(Duration::from_millis(200)).await;
    child.terminate();
    wait_for_clean_exit(&mut child).await;
    let output = child.output();
    assert_value_free_output("sigterm during the wait", &output);
    assert!(
        output.status.success(),
        "SIGTERM during the interval wait was not a clean exit: {:?}",
        output.status
    );
}

/// A job store that cannot be read for a while (a restart or failover) does
/// not end the loop: the host names the closed cause on stderr, waits one
/// delay, and the next pass runs once the store answers again.
#[tokio::test]
async fn actual_cli_interval_loop_survives_a_store_that_stops_answering() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page()), (200, reply_page_end())],
        job_fixture::Edits::Ordered,
    )
    .await;
    set_acceptance_interval(&fixture);
    let isolated = isolated().await;
    let receiver = FixtureReceiver::start(vec![
        Scripted::Acknowledge {
            run_id: Some("outage-a".to_string()),
        },
        Scripted::Acknowledge {
            run_id: Some("outage-b".to_string()),
        },
    ])
    .await;
    let mut args = fixture_pass_args(&fixture, &receiver);
    args.push("--loop".into());
    let mut child = ManagedChild::spawn(&isolated.url, args);
    let first = wait_for_persisted_pass(&mut child, &isolated.pool, None).await;

    let admin = isolated.pool.get().await.expect("a pooled client");
    admin
        .batch_execute("ALTER TABLE adapter_job_state RENAME TO adapter_job_state_away")
        .await
        .expect("take the state table away");
    // The next pass is due within three seconds and reads a refusing store.
    tokio::time::timeout(Duration::from_secs(45), async {
        while !child
            .stderr_text()
            .contains("adapter.job.store-unreachable")
        {
            assert!(
                child.try_wait().is_none(),
                "the loop ended on a store that stopped answering: {}",
                child.stderr_text()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the loop reports the store that stopped answering");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        child.try_wait().is_none(),
        "the loop ended on a store that stopped answering"
    );
    admin
        .batch_execute("ALTER TABLE adapter_job_state_away RENAME TO adapter_job_state")
        .await
        .expect("bring the state table back");
    drop(admin);

    wait_for_persisted_pass(&mut child, &isolated.pool, Some(first)).await;
    child.terminate();
    wait_for_clean_exit(&mut child).await;
    let output = child.output();
    assert!(output.status.success(), "{:?}", output.status);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("adapter.job.store-unreachable cause=sqlstate-42P01"),
        "the loop names the closed cause: {stderr}"
    );
    assert!(
        stderr.contains("next:"),
        "the loop names the operator's next step: {stderr}"
    );
    assert!(
        !stderr.contains("db error") && !stderr.contains(SOURCE_SECRET_MARKER),
        "the outage line is value-free: {stderr}"
    );
}

/// A stop signal that arrives while a pass is running is not lost: the host
/// finishes the pass, releases the lease, and exits 0 instead of waiting for
/// a second signal during the next wait.
#[tokio::test]
async fn actual_cli_interval_loop_finishes_the_running_pass_on_sigterm() {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page()), (200, reply_page_end())],
        job_fixture::Edits::Ordered,
    )
    .await;
    set_acceptance_interval(&fixture);
    let isolated = isolated().await;
    // The first delivery never answers, so the pass is in flight until the
    // fixture destination's own five-second timeout stops it.
    let receiver = FixtureReceiver::start(vec![Scripted::Hang]).await;
    let mut args = fixture_pass_args(&fixture, &receiver);
    args.push("--loop".into());
    let mut child = ManagedChild::spawn(&isolated.url, args);
    tokio::time::timeout(Duration::from_secs(45), async {
        while receiver.requests().is_empty() {
            if let Some(status) = child.try_wait() {
                panic!("adapter-job exited before the hung delivery began: {status}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the pass reached the destination within 45 seconds");
    child.terminate();
    // The pass ends at the five-second delivery timeout; allow for that.
    tokio::time::timeout(Duration::from_secs(20), async {
        while child.try_wait().is_none() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("adapter-job exits after the running pass ends");
    let output = child.output();
    assert!(
        output.status.success(),
        "SIGTERM during a pass was not a clean exit: {:?}",
        output.status
    );
    let row = state(&isolated.pool, "case-daily").await;
    assert!(
        row.lease_expires
            .is_none_or(|expires| expires <= SystemTime::now()),
        "the finished pass released the lease"
    );
}

#[tokio::test]
async fn migration_preserves_completed_passes_and_allows_new_jobs_without_a_pass() {
    let isolated = unmigrated().await;
    install_schema_103(&isolated.pool).await;
    let mut client = isolated.pool.get().await.unwrap();
    client
        .batch_execute(include_str!(
            "../src/store/migrations/0104_revision_possibly_admitted.sql"
        ))
        .await
        .unwrap();
    client
        .batch_execute(
            "INSERT INTO adapter_job_schema_migrations(version, applied_at) VALUES (104, now());
         INSERT INTO adapter_job_state(job_id, last_pass_at) VALUES ('case-daily', now())",
        )
        .await
        .unwrap();

    store::migrate(&mut client).await.unwrap();
    let legacy = state(&isolated.pool, "case-daily").await;
    assert!(legacy.last_pass_at.is_some());
    assert_eq!(legacy.last_pass_posture, None);
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page_end())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let status = run_job_without_env(
        &isolated.url,
        job_args("status", &fixture, &["--posture", "production"]),
        &["REGISTRY_STACK_POSTURE"],
    )
    .await;
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let report: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(report["findings"], json!([]), "{report}");

    let receiver = FixtureReceiver::start(vec![Scripted::Acknowledge { run_id: None }]).await;
    let pass = run_job_without_env(
        &isolated.url,
        fixture_pass_args(&fixture, &receiver),
        &["REGISTRY_STACK_POSTURE"],
    )
    .await;
    assert!(
        pass.status.success(),
        "{}",
        String::from_utf8_lossy(&pass.stderr)
    );
    assert_eq!(
        state(&isolated.pool, "case-daily").await.last_pass_posture,
        Some(registry_platform_config::Posture::Production)
    );

    store::ensure_state(&client, "new-job").await.unwrap();
    let fresh = state(&isolated.pool, "new-job").await;
    assert_eq!(fresh.last_pass_at, None);
    assert_eq!(fresh.last_pass_posture, None);

    let error = client
        .execute(
            "INSERT INTO adapter_job_state (job_id, last_pass_at, last_pass_posture)
         VALUES ('unknown-posture', now(), 'staging')",
            &[],
        )
        .await
        .expect_err("staging is outside the closed posture set");
    let error = error.as_db_error().unwrap();
    assert_eq!(
        *error.code(),
        tokio_postgres::error::SqlState::CHECK_VIOLATION
    );
    assert_eq!(
        error.constraint(),
        Some("adapter_job_state_last_pass_posture_check")
    );

    client.batch_execute(
        "ALTER TABLE adapter_job_state DROP CONSTRAINT adapter_job_state_last_pass_posture_check;
         UPDATE adapter_job_state SET last_pass_posture = 'staging' WHERE job_id = 'case-daily'"
    ).await.unwrap();
    assert!(store::read_state(&client, "case-daily").await.is_err());
}

#[tokio::test]
async fn expired_development_lease_retains_the_store_posture() {
    use registry_platform_config::Posture::{Development, Production};

    let isolated = isolated().await;
    let client = isolated.pool.get().await.unwrap();
    store::ensure_state(&client, "case-daily").await.unwrap();
    let ttl = Duration::from_secs(60);
    assert!(store::take_lease(&client, "case-daily", ttl, Development)
        .await
        .unwrap()
        .is_some());
    client
        .batch_execute(
            "UPDATE adapter_job_state SET lease_expires = now() - interval '1 second' \
             WHERE job_id = 'case-daily'",
        )
        .await
        .unwrap();
    let refusal = store::take_lease(&client, "case-daily", ttl, Production)
        .await
        .err()
        .expect("the expired development lease still fences production");
    assert!(matches!(
        refusal,
        store::StoreError::PostureMismatch {
            recorded: Development
        }
    ));
    assert!(refusal.to_string().contains("adapter.job.posture-mismatch"));
}

#[tokio::test]
async fn status_reports_a_pass_recorded_in_a_different_posture() {
    for (recorded, other) in [("development", "production"), ("production", "development")] {
        let mut page = reply_page_end();
        page["nextCursor"] = json!("p2");
        let fixture = JobFixture::start(
            job_fixture::PAGE_SCRIPT,
            vec![(200, page); 3],
            job_fixture::Edits::Ordered,
        )
        .await;
        let receiver = FixtureReceiver::start(vec![Scripted::Acknowledge { run_id: None }]).await;
        let isolated = isolated().await;
        let mut pass_args = fixture_pass_args(&fixture, &receiver);
        pass_args.extend(["--posture".into(), recorded.into()]);
        let pass = run_job_without_env(&isolated.url, pass_args, &["REGISTRY_STACK_POSTURE"]).await;
        assert!(
            pass.status.success(),
            "{}",
            String::from_utf8_lossy(&pass.stderr)
        );

        let before = state(&isolated.pool, "case-daily").await;
        assert!(
            before.position.is_some(),
            "the settled pass saved its cursor"
        );
        let declared_posture = registry_platform_config::Posture::parse(other).unwrap();
        let client = isolated.pool.get().await.unwrap();
        assert!(matches!(
            store::take_lease(&client, "case-daily", Duration::from_secs(60), declared_posture).await,
            Err(store::StoreError::PostureMismatch { recorded: found })
                if found.as_str() == recorded
        ));
        assert!(matches!(
            store::mark_rescan_due(&client, "case-daily", declared_posture).await,
            Err(store::StoreError::PostureMismatch { recorded: found })
                if found.as_str() == recorded
        ));
        drop(client);

        for declared in [recorded, other] {
            let status = run_job_without_env(
                &isolated.url,
                job_args("status", &fixture, &["--posture", declared]),
                &["REGISTRY_STACK_POSTURE"],
            )
            .await;
            assert!(
                status.status.success(),
                "{}",
                String::from_utf8_lossy(&status.stderr)
            );
            let report: Value = serde_json::from_slice(&status.stdout).unwrap();
            assert_eq!(report["items"]["acknowledged"], 1, "{report}");
            let expected = if declared == recorded {
                json!([])
            } else {
                json!([{
                    "code": "adapter.job.posture-mismatch",
                    "recordedPosture": recorded,
                    "declaredPosture": declared,
                    "message": "The job store records a different posture.",
                    "suggestedAction": "Use the recorded posture, or use a fresh store when changing the deployment posture. Run adapter-job status to see both postures."
                }])
            };
            assert_eq!(report["findings"], expected, "{report}");
        }
        for dry_run in [true, false] {
            let mut args = if dry_run {
                job_args("pass", &fixture, &["--dry-run"])
            } else {
                fixture_pass_args(&fixture, &receiver)
            };
            args.extend(["--posture".into(), other.into()]);
            let refused =
                run_job_without_env(&isolated.url, args, &["REGISTRY_STACK_POSTURE"]).await;
            let stdout = String::from_utf8_lossy(&refused.stdout);
            let stderr = String::from_utf8_lossy(&refused.stderr);
            assert!(
                !refused.status.success(),
                "dry run {dry_run}: {stdout} {stderr}"
            );
            assert!(
                stdout.contains("adapter.job.posture-mismatch")
                    || stderr.contains("adapter.job.posture-mismatch"),
                "{stdout} {stderr}"
            );
        }
        set_acceptance_interval(&fixture);
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut runtime: Value =
            serde_json::from_slice(&std::fs::read(&fixture.runtime).unwrap()).unwrap();
        runtime["metricsListener"] = json!({"bind": socket.local_addr().unwrap().to_string()});
        std::fs::write(&fixture.runtime, serde_json::to_vec(&runtime).unwrap()).unwrap();
        let mut args = fixture_pass_args(&fixture, &receiver);
        args.extend(["--loop".into(), "--posture".into(), other.into()]);
        let mut loop_child = ManagedChild::spawn(&isolated.url, args);
        wait_for_clean_exit(&mut loop_child).await;
        let refused = loop_child.output();
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "{stderr}");
        assert!(stderr.contains("adapter.job.posture-mismatch"), "{stderr}");
        assert!(
            !stderr.contains("adapter.job.metrics-listening"),
            "{stderr}"
        );

        let after = state(&isolated.pool, "case-daily").await;
        assert_eq!(after.position, before.position);
        assert_eq!(after.last_pass_at, before.last_pass_at);
        assert_eq!(after.last_pass_posture, before.last_pass_posture);
        assert_eq!(after.lease_expires, before.lease_expires);
        assert_eq!(after.last_rescan_at, before.last_rescan_at);
        assert_eq!(after.rescan_active, before.rescan_active);
    }
}

async fn assert_job_posture_recovery(dry_run: bool) {
    let fixture = JobFixture::start(
        job_fixture::PAGE_SCRIPT,
        vec![(200, reply_page_end())],
        job_fixture::Edits::Ordered,
    )
    .await;
    let receiver = FixtureReceiver::start(vec![]).await;
    let isolated = isolated().await;
    let client = isolated.pool.get().await.unwrap();
    client
        .batch_execute(
            "INSERT INTO adapter_job_state (job_id, last_pass_posture) \
             VALUES ('case-daily', 'development')",
        )
        .await
        .unwrap();
    let mut args = if dry_run {
        job_args("pass", &fixture, &["--dry-run"])
    } else {
        fixture_pass_args(&fixture, &receiver)
    };
    args.extend(["--posture".into(), "production".into()]);
    let refused = run_job_without_env(&isolated.url, args, &["REGISTRY_STACK_POSTURE"]).await;
    assert!(!refused.status.success());
    let report: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(
        report["stopped"]["code"],
        "page-fault:adapter.job.posture-mismatch"
    );
    let next = report["stopped"]["next"].as_str().unwrap_or_default();
    assert!(next.contains("Use the recorded posture"), "{report}");
    assert!(next.contains("use a fresh store"), "{report}");
}

#[tokio::test]
async fn once_pass_posture_refusal_reports_recovery() {
    assert_job_posture_recovery(false).await;
}

#[tokio::test]
async fn preview_pass_posture_refusal_reports_recovery() {
    assert_job_posture_recovery(true).await;
}

#[test]
fn job_database_fixture_rejects_non_numeric_loopback_hosts_before_connecting() {
    for url in [
        "postgresql://test@10.0.0.5/job",
        "postgresql://test@localhost/job",
        "postgresql://test@127.0.0.1,10.0.0.5/job",
    ] {
        let failure = std::panic::catch_unwind(|| job_fixture::validate_test_database_url(url))
            .expect_err("the harness must refuse this URL before connecting");
        let message = failure
            .downcast_ref::<&str>()
            .expect("a fixed panic message");
        assert_eq!(
            *message,
            "ADAPTER_TEST_DATABASE_URL must name a numeric loopback host"
        );
    }
    job_fixture::validate_test_database_url("postgresql://test@127.0.0.2/job");
    job_fixture::validate_test_database_url("postgresql://test@[::1]/job");
}
