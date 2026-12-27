// SPDX-License-Identifier: Apache-2.0

//! Real job-host proofs for the separate hook ingress. Hook-attribution cases
//! hold reconciliation sixty seconds away; the lost-hook case deliberately
//! uses a 250 millisecond interval to prove reconciliation.
#![cfg(all(feature = "job-hook", feature = "postgres-test"))]

use std::io::Write as _;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Child, Command, Output, Stdio};
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use tokio_postgres::{Config as PgConfig, NoTls};

#[path = "support/fixture_receiver.rs"]
mod fixture_receiver;
#[path = "support/job_fixture.rs"]
mod job_fixture;

use fixture_receiver::{FixtureReceiver, Scripted};
use job_fixture::{reply_page_end, Edits, JobFixture, PAGE_SCRIPT};

static NEXT_SCHEMA: AtomicU32 = AtomicU32::new(0);
const HOOK_BODY_MARKER: &str = "hook-body-must-never-cross-the-trigger-boundary";

struct HoldingReceiver {
    url: String,
    requests: Arc<AtomicUsize>,
    arrived: Arc<tokio::sync::Semaphore>,
    release: Arc<tokio::sync::Semaphore>,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

impl HoldingReceiver {
    async fn start() -> Self {
        #[derive(Clone)]
        struct State {
            requests: Arc<AtomicUsize>,
            arrived: Arc<tokio::sync::Semaphore>,
            release: Arc<tokio::sync::Semaphore>,
        }

        async fn deliver(
            axum::extract::State(state): axum::extract::State<State>,
        ) -> axum::response::Json<Value> {
            state.requests.fetch_add(1, Ordering::SeqCst);
            state.arrived.add_permits(1);
            state
                .release
                .acquire()
                .await
                .expect("the release semaphore stays open")
                .forget();
            axum::response::Json(json!({
                "outcome": "acknowledged",
                "runId": "duplicate-running"
            }))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("the holding fixture binds");
        let address = listener.local_addr().expect("the holding fixture address");
        let requests = Arc::new(AtomicUsize::new(0));
        let arrived = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let state = State {
            requests: Arc::clone(&requests),
            arrived: Arc::clone(&arrived),
            release: Arc::clone(&release),
        };
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            axum::serve(
                listener,
                axum::Router::new()
                    .route("/deliver", axum::routing::post(deliver))
                    .with_state(state),
            )
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("the holding fixture serves");
        });
        Self {
            url: format!("http://{address}/deliver"),
            requests,
            arrived,
            release,
            _shutdown: shutdown,
        }
    }

    async fn wait_for_request(&self) {
        tokio::time::timeout(Duration::from_secs(20), self.arrived.acquire())
            .await
            .expect("the running pass reaches its held destination")
            .expect("the arrival semaphore stays open")
            .forget();
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn release(&self) {
        self.release.add_permits(1);
    }
}

struct ManagedChild {
    child: Option<Child>,
    hook_address: mpsc::Receiver<SocketAddr>,
    stderr_reader: Option<std::thread::JoinHandle<Vec<u8>>>,
}

impl ManagedChild {
    fn spawn(database_url: &str, fixture: &JobFixture, fixture_url: &str) -> Self {
        Self::spawn_in_posture(database_url, fixture, fixture_url, "production")
    }

    fn spawn_in_posture(
        database_url: &str,
        fixture: &JobFixture,
        fixture_url: &str,
        posture: &str,
    ) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_adapter-job"))
            .env("JOB_TEST_DB", database_url)
            .env_remove("REGISTRY_STACK_POSTURE")
            .args([
                "pass",
                fixture.job.to_str().expect("a UTF-8 job path"),
                "--pack",
                fixture.pack.to_str().expect("a UTF-8 pack path"),
                "--runtime",
                fixture.runtime.to_str().expect("a UTF-8 runtime path"),
                "--fixture",
                "--fixture-url",
                fixture_url,
                "--loop",
                "--posture",
                posture,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the real adapter-job host");
        let stderr = child.stderr.take().expect("capture adapter-job stderr");
        let (address_tx, hook_address) = mpsc::sync_channel(1);
        let stderr_reader = std::thread::spawn(move || {
            use std::io::BufRead as _;

            let mut captured = Vec::new();
            for line in std::io::BufReader::new(stderr).lines() {
                let line = line.expect("read adapter-job stderr");
                if let Some(value) = line.strip_prefix("adapter.job.hook-listening address=") {
                    let address = value.parse().expect("the hook startup address is a socket");
                    let _ = address_tx.send(address);
                }
                captured.extend_from_slice(line.as_bytes());
                captured.push(b'\n');
            }
            captured
        });
        Self {
            child: Some(child),
            hook_address,
            stderr_reader: Some(stderr_reader),
        }
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child
            .as_mut()
            .expect("the child is present")
            .try_wait()
            .expect("poll the adapter-job child")
    }

    fn interrupt(&mut self) {
        self.signal("-INT");
    }

    fn terminate(&mut self) {
        self.signal("-TERM");
    }

    fn signal(&mut self, flag: &str) {
        let pid = self
            .child
            .as_ref()
            .expect("the child is present")
            .id()
            .to_string();
        let output = Command::new("kill")
            .args([flag, pid.as_str()])
            .output()
            .expect("send a signal to adapter-job");
        assert!(
            output.status.success(),
            "{flag} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    async fn wait_for_exit(&mut self, deadline: Duration) {
        tokio::time::timeout(deadline, async {
            loop {
                if self.try_wait().is_some() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("adapter-job exits within the host shutdown bound");
    }

    fn output(&mut self) -> Output {
        let mut output = self
            .child
            .take()
            .expect("the child is present")
            .wait_with_output()
            .expect("collect adapter-job output");
        output.stderr = self
            .stderr_reader
            .take()
            .expect("the stderr reader is present")
            .join()
            .expect("join the stderr reader");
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
                    eprintln!("failed to kill adapter-job hook test child: {error}");
                }
            }
            Err(error) => eprintln!("failed to poll adapter-job hook test child: {error}"),
        }
        if let Err(error) = child.wait() {
            eprintln!("failed to wait for adapter-job hook test child: {error}");
        }
        if let Some(reader) = self.stderr_reader.take() {
            let _ = reader.join();
        }
    }
}

async fn connect(url: &str) -> tokio_postgres::Client {
    let mut config = PgConfig::from_str(url).expect("parse the PostgreSQL test URL");
    config.ssl_mode(tokio_postgres::config::SslMode::Disable);
    let (client, connection) = config.connect(NoTls).await.expect("connect to PostgreSQL");
    tokio::spawn(async move {
        connection.await.expect("the test PostgreSQL connection");
    });
    client
}

/// One disposable schema on the shared test server. Dropping the guard drops
/// the schema, so repeated runs do not accumulate `adapter_hook_*` schemas.
struct IsolatedDatabase {
    base: String,
    schema: String,
    url: String,
    runtime_role: Option<String>,
}

impl std::ops::Deref for IsolatedDatabase {
    type Target = str;

    fn deref(&self) -> &str {
        &self.url
    }
}

impl Drop for IsolatedDatabase {
    fn drop(&mut self) {
        let base = self.base.clone();
        let schema = self.schema.clone();
        let runtime_role = self.runtime_role.take();
        let result = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a cleanup runtime")
                .block_on(async move {
                    let (admin, connection) = tokio_postgres::connect(&base, NoTls).await?;
                    let task = tokio::spawn(connection);
                    admin
                        .batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE"))
                        .await?;
                    if let Some(role) = runtime_role {
                        admin.batch_execute(&format!("DROP ROLE {role}")).await?;
                    }
                    task.abort();
                    Ok::<(), tokio_postgres::Error>(())
                })
        })
        .join();
        if !matches!(result, Ok(Ok(()))) {
            eprintln!("isolated hook-test schema {} cleanup failed", self.schema);
        }
    }
}

async fn isolated_database_url() -> IsolatedDatabase {
    let base = crate::job_fixture::test_database_url();
    let serial = NEXT_SCHEMA.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the test clock follows the Unix epoch")
        .as_nanos();
    let schema = format!("adapter_hook_{nanos}_{serial}");
    let admin = connect(&base).await;
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .expect("create an isolated hook-test schema");
    let separator = if base.contains('?') { '&' } else { '?' };
    let url = format!("{base}{separator}options=-csearch_path%3D{schema}");
    IsolatedDatabase {
        base,
        schema,
        url,
        runtime_role: None,
    }
}

impl IsolatedDatabase {
    async fn split_runtime(&mut self, fixture: &JobFixture) -> (String, String) {
        let config = PgConfig::from_str(&self.url).expect("the synthetic database URL parses");
        let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(config, NoTls))
            .build()
            .expect("build the fixture migration pool");
        let mut client = pool.get().await.unwrap();
        registry_adapter_job::store::migrate(&mut client)
            .await
            .expect("apply the maintained job migrations");

        let role = format!("{}_runtime", self.schema);
        let schema = &self.schema;
        connect(&self.url)
            .await
            .batch_execute(&format!(
                "CREATE ROLE {role} LOGIN PASSWORD 'synthetic-runtime-password';
                 GRANT USAGE ON SCHEMA {schema} TO {role};
                 GRANT SELECT ON adapter_job_schema_migrations TO {role};
                 GRANT SELECT, INSERT, UPDATE ON adapter_job_items, adapter_job_state TO {role}"
            ))
            .await
            .expect("grant the synthetic non-owner role its job-store privileges");
        self.runtime_role = Some(role.clone());

        let mut runtime: Value = serde_json::from_slice(&std::fs::read(&fixture.runtime).unwrap())
            .expect("the fixture runtime is JSON");
        runtime["store"]["migrationUrlRef"] = json!("secret:env/JOB_TEST_DB_MIGRATION");
        std::fs::write(
            &fixture.runtime,
            serde_json::to_vec_pretty(&runtime).unwrap(),
        )
        .unwrap();

        let (scheme, rest) = self.url.split_once("://").expect("a fixture URL scheme");
        let (_, host) = rest.split_once('@').expect("a fixture login");
        (
            format!("{scheme}://{role}:synthetic-runtime-password@{host}"),
            role,
        )
    }
}

async fn schema_exists(base: &str, schema: &str) -> bool {
    let admin = connect(base).await;
    let row = admin
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)",
            &[&schema],
        )
        .await
        .expect("query the test server namespaces");
    row.get(0)
}

fn configure_hook(fixture: &JobFixture, initial_delay_milliseconds: u64, burst: u64) {
    let authored = std::fs::read_to_string(&fixture.job).expect("read the fixture job");
    let with_hook = authored.replace(
        "    delayMilliseconds: 60000",
        &format!("    delayMilliseconds: 60000\n    initialDelayMilliseconds: {initial_delay_milliseconds}\n  - kind: hook\n    path: /hooks/kobo\n    binding: kobo"),
    );
    assert_ne!(with_hook, authored, "the fixture gains a hook trigger");
    std::fs::write(&fixture.job, with_hook).expect("write the hook job");

    let secret_root = fixture
        .runtime
        .parent()
        .expect("the fixture runtime has a directory")
        .join("hook-secrets");
    std::fs::create_dir(&secret_root).expect("create the hook secret root");
    std::fs::set_permissions(&secret_root, std::fs::Permissions::from_mode(0o700))
        .expect("confine the hook secret root");
    for (name, value) in [
        ("username", "kobo"),
        ("password", "synthetic-hook-password"),
    ] {
        let path = secret_root.join(name);
        std::fs::write(&path, value).expect("write a synthetic hook credential");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("confine the hook credential");
    }

    let mut runtime: Value =
        serde_json::from_slice(&std::fs::read(&fixture.runtime).expect("read the fixture runtime"))
            .expect("the fixture runtime is JSON");
    runtime["secretProviders"] = json!({
        "environment": {},
        "file": {"root": secret_root}
    });
    runtime["hookIngress"] = json!({
        "listener": {
            "bind": "127.0.0.1:0",
            "tlsTermination": "loopback-plaintext"
        },
        "sources": {
            "kobo": {
                "usernameRef": "secret:file/username",
                "passwordRef": "secret:file/password",
                "requestsPerMinute": 60,
                "burst": burst
            }
        }
    });
    std::fs::write(
        &fixture.runtime,
        serde_json::to_vec_pretty(&runtime).expect("render the hook runtime"),
    )
    .expect("write the hook runtime");
}

async fn wait_for_listener(child: &mut ManagedChild) -> SocketAddr {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if child.try_wait().is_some() {
                let output = child.output();
                panic!(
                    "adapter-job exited before hook ingress bound: {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            if let Ok(address) = child.hook_address.try_recv() {
                assert!(address.ip().is_loopback());
                assert_ne!(address.port(), 0);
                assert!(TcpStream::connect_timeout(&address, Duration::from_secs(10)).is_ok());
                return address;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the real hook listener reports its bound port within 20 seconds")
}

async fn wait_for_ready(client: &reqwest::Client, url: &str) -> reqwest::Response {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let response = client.get(url).send().await.expect("read job readiness");
            if response.status() == 200 {
                return response;
            }
            assert_eq!(response.status(), 503);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the job pass loop starts and reports readiness")
}

async fn wait_for_pass(database_url: &str, receiver: &FixtureReceiver) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if receiver.requests().len() == 1 {
                let client = connect(database_url).await;
                if client
                    .query_opt(
                        "SELECT last_pass_at FROM adapter_job_state WHERE job_id = $1",
                        &[&"case-daily"],
                    )
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|row| row.get::<_, Option<SystemTime>>(0).is_some())
                {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the hook-started pass persists within 20 seconds");
}

#[tokio::test]
async fn an_isolated_hook_schema_is_dropped_with_its_guard() {
    let database = isolated_database_url().await;
    let base = database.base.clone();
    let schema = database.schema.clone();
    assert!(
        schema_exists(&base, &schema).await,
        "the guard creates its schema"
    );
    drop(database);
    assert!(
        !schema_exists(&base, &schema).await,
        "dropping the guard drops {schema}"
    );
}

#[tokio::test]
async fn hook_listener_probes_follow_the_read_only_job_store_checks() {
    let fixture = JobFixture::start(PAGE_SCRIPT, vec![], Edits::Ordered).await;
    configure_hook(&fixture, 60_000, 1);
    let mut database = isolated_database_url().await;
    let (runtime_url, role) = database.split_runtime(&fixture).await;
    let receiver = FixtureReceiver::start(vec![]).await;
    let mut child =
        ManagedChild::spawn_in_posture(&runtime_url, &fixture, &receiver.url, "development");
    let address = wait_for_listener(&mut child).await;
    let client = registry_platform_httputil::reqwest_client_builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let probe = |method, path| {
        client
            .request(method, format!("http://{address}{path}"))
            .send()
    };
    const READY: &str = r#"{"developmentSettings":[],"posture":"development","status":"ready"}"#;
    const NOT_READY: &str = r#"{"status":"not-ready"}"#;

    for (path, body) in [("/health", r#"{"status":"ok"}"#), ("/ready", READY)] {
        let response = if path == "/ready" {
            wait_for_ready(&client, &format!("http://{address}/ready")).await
        } else {
            probe(reqwest::Method::GET, path).await.unwrap()
        };
        assert_job_probe(response, 200, body, Some("development")).await;
        assert_job_probe(
            probe(reqwest::Method::HEAD, path).await.unwrap(),
            200,
            "",
            Some("development"),
        )
        .await;
        let refused = probe(reqwest::Method::POST, path).await.unwrap();
        assert_eq!(refused.status(), 405);
        assert_eq!(refused.headers()["allow"], "GET");
        assert_eq!(refused.headers()["cache-control"], "no-store");
        assert_eq!(refused.headers()["registry-posture"], "development");
        assert!(refused.bytes().await.unwrap().is_empty());
    }

    let db = connect(&database).await;
    assert_eq!(
        db.query_one("SELECT count(*) FROM adapter_job_state", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    db.batch_execute(&format!("REVOKE UPDATE ON adapter_job_items FROM {role}"))
        .await
        .unwrap();
    connect(&runtime_url)
        .await
        .query_one("SELECT count(*) FROM adapter_job_items", &[])
        .await
        .expect("the runtime role still has SELECT on the item table");
    assert_job_probe(
        probe(reqwest::Method::GET, "/ready").await.unwrap(),
        503,
        NOT_READY,
        Some("development"),
    )
    .await;
    assert_job_probe(
        probe(reqwest::Method::GET, "/health").await.unwrap(),
        200,
        r#"{"status":"ok"}"#,
        Some("development"),
    )
    .await;
    db.batch_execute(&format!("GRANT UPDATE ON adapter_job_items TO {role}"))
        .await
        .unwrap();
    assert_job_probe(
        probe(reqwest::Method::GET, "/ready").await.unwrap(),
        200,
        READY,
        Some("development"),
    )
    .await;
    db.batch_execute("INSERT INTO adapter_job_state (job_id, last_pass_posture) VALUES ('case-daily', 'production')").await.unwrap();
    assert_job_probe(
        probe(reqwest::Method::GET, "/ready").await.unwrap(),
        503,
        r#"{"status":"not-ready"}"#,
        Some("development"),
    )
    .await;
    db.batch_execute("UPDATE adapter_job_state SET last_pass_posture = 'development'")
        .await
        .unwrap();
    assert_eq!(
        probe(reqwest::Method::GET, "/ready")
            .await
            .unwrap()
            .status(),
        200
    );
    db.batch_execute("ALTER TABLE adapter_job_items RENAME TO unavailable_items")
        .await
        .unwrap();
    assert_job_probe(
        probe(reqwest::Method::HEAD, "/ready").await.unwrap(),
        503,
        "",
        Some("development"),
    )
    .await;
    db.batch_execute(
        "ALTER TABLE unavailable_items RENAME TO adapter_job_items;
         INSERT INTO adapter_job_schema_migrations (version, applied_at) VALUES (99, now())",
    )
    .await
    .unwrap();
    assert_job_probe(
        probe(reqwest::Method::GET, "/ready").await.unwrap(),
        200,
        READY,
        Some("development"),
    )
    .await;
    db.batch_execute("DELETE FROM adapter_job_schema_migrations WHERE version = 103")
        .await
        .unwrap();
    assert_job_probe(
        probe(reqwest::Method::GET, "/ready").await.unwrap(),
        503,
        NOT_READY,
        Some("development"),
    )
    .await;
    db.batch_execute(
        "INSERT INTO adapter_job_schema_migrations (version, applied_at) VALUES (103, now())",
    )
    .await
    .unwrap();
    assert_job_probe(
        probe(reqwest::Method::GET, "/ready").await.unwrap(),
        200,
        READY,
        Some("development"),
    )
    .await;
    db.batch_execute("DELETE FROM adapter_job_schema_migrations WHERE version = (SELECT max(version) FROM adapter_job_schema_migrations)").await.unwrap();
    assert_job_probe(
        probe(reqwest::Method::GET, "/ready").await.unwrap(),
        503,
        r#"{"status":"not-ready"}"#,
        Some("development"),
    )
    .await;
    assert_job_probe(
        probe(reqwest::Method::GET, "/health").await.unwrap(),
        200,
        r#"{"status":"ok"}"#,
        Some("development"),
    )
    .await;
    assert!(fixture.double.requests().is_empty());
    assert!(receiver.requests().is_empty());
    child.interrupt();
    child.wait_for_exit(Duration::from_secs(15)).await;
    assert!(child.output().status.success());
}

async fn assert_job_probe(
    response: reqwest::Response,
    status: u16,
    body: &str,
    posture_header: Option<&str>,
) {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response
            .headers()
            .get("registry-posture")
            .map(|value| value.to_str().unwrap()),
        posture_header
    );
    assert!(!response.headers().contains_key("x-registry-request-id"));
    assert_eq!(response.text().await.unwrap(), body);
}

#[tokio::test]
async fn a_colliding_hook_still_authenticates_post_and_readiness_tracks_shutdown() {
    let fixture =
        JobFixture::start(PAGE_SCRIPT, vec![(200, reply_page_end())], Edits::Ordered).await;
    configure_hook(&fixture, 60_000, 1);
    let authored = std::fs::read_to_string(&fixture.job).unwrap();
    std::fs::write(
        &fixture.job,
        authored.replace("path: /hooks/kobo", "path: /ready"),
    )
    .unwrap();
    let database = isolated_database_url().await;
    let receiver = HoldingReceiver::start().await;
    let mut child = ManagedChild::spawn(&database, &fixture, &receiver.url);
    let address = wait_for_listener(&mut child).await;
    let client = registry_platform_httputil::reqwest_client_builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let url = format!("http://{address}/ready");

    assert_job_probe(
        wait_for_ready(&client, &url).await,
        200,
        r#"{"developmentSettings":[],"posture":"production","status":"ready"}"#,
        None,
    )
    .await;
    assert_job_probe(client.head(&url).send().await.unwrap(), 200, "", None).await;

    let holder = connect(&database).await;
    holder
        .batch_execute("BEGIN; LOCK TABLE adapter_job_state IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("hold the job state table for ordinary maintenance");
    let holder_pid: i32 = holder
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let observer = connect(&database).await;
    let observe_wait = async {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(row) = observer
                    .query_opt(
                        "SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
                        &[&holder_pid],
                    )
                    .await
                    .expect("observe the readiness read waiting on maintenance")
                {
                    return row.get::<_, i32>(0);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the readiness read reached PostgreSQL")
    };
    let started = tokio::time::Instant::now();
    let (response, probe_pid) = tokio::join!(client.get(&url).send(), observe_wait);
    // The readiness budget, not the 30-second client timeout, ended the read.
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_job_probe(response.unwrap(), 503, r#"{"status":"not-ready"}"#, None).await;
    let clean = observer
        .query_one(
            "SELECT NOT EXISTS (SELECT 1 FROM pg_stat_activity
             WHERE pid = $1 AND (state <> 'idle' OR xact_start IS NOT NULL))",
            &[&probe_pid],
        )
        .await
        .unwrap()
        .get::<_, bool>(0);
    holder.batch_execute("ROLLBACK").await.unwrap();
    assert!(
        clean,
        "the readiness response must leave no running read or open transaction"
    );
    assert_job_probe(
        client.get(&url).send().await.unwrap(),
        200,
        r#"{"developmentSettings":[],"posture":"production","status":"ready"}"#,
        None,
    )
    .await;

    let refused = client.put(&url).send().await.unwrap();
    assert_eq!(refused.status(), 405);
    assert!(!refused.headers().contains_key("allow"));
    assert_eq!(
        refused.text().await.unwrap(),
        r#"{"code":"adapter.job.hook-method"}"#
    );
    let forged = client.post(&url).send().await.unwrap();
    assert_eq!(forged.status(), 401);
    assert!(forged.headers().contains_key("www-authenticate"));
    assert!(fixture.double.requests().is_empty());
    assert_eq!(receiver.request_count(), 0);

    let accepted = client
        .post(&url)
        .basic_auth("kobo", Some("synthetic-hook-password"))
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), 202);
    assert_eq!(accepted.text().await.unwrap(), r#"{"status":"started"}"#);
    receiver.wait_for_request().await;
    child.terminate();
    let draining = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let response = client.get(&url).send().await.unwrap();
            if response.status() == 503 {
                break response;
            }
            assert_eq!(response.status(), 200);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the host stops reporting readiness while the last pass is in flight");
    assert_job_probe(draining, 503, r#"{"status":"not-ready"}"#, None).await;
    assert_job_probe(
        client
            .get(format!("http://{address}/health"))
            .send()
            .await
            .unwrap(),
        200,
        r#"{"status":"ok"}"#,
        None,
    )
    .await;
    receiver.release();
    child.wait_for_exit(Duration::from_secs(15)).await;
    assert!(child.output().status.success());
    assert_eq!(receiver.request_count(), 1);
    assert_eq!(fixture.double.requests().len(), 1);
}

#[tokio::test]
async fn actual_cli_hook_starts_one_postgres_backed_pass_without_using_its_body() {
    let fixture =
        JobFixture::start(PAGE_SCRIPT, vec![(200, reply_page_end())], Edits::Ordered).await;
    configure_hook(&fixture, 60_000, 1);
    let database_url = isolated_database_url().await;
    let receiver = FixtureReceiver::start(vec![Scripted::Acknowledge {
        run_id: Some("hook-run".to_string()),
    }])
    .await;
    let mut child = ManagedChild::spawn(&database_url, &fixture, &receiver.url);
    let address = wait_for_listener(&mut child).await;

    let forged = registry_platform_httputil::reqwest_client()
        .post(format!("http://{address}/hooks/kobo"))
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Basic {}", STANDARD.encode("kobo:forged-password")),
        )
        .send()
        .await
        .expect("send the forged hook");
    assert_eq!(forged.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(!forged.headers().contains_key("registry-posture"));
    assert!(fixture.double.requests().is_empty());

    let authorization = format!("Basic {}", STANDARD.encode("kobo:synthetic-hook-password"));
    let response = registry_platform_httputil::reqwest_client()
        .post(format!("http://{address}/hooks/kobo"))
        .header(reqwest::header::AUTHORIZATION, authorization)
        .body(HOOK_BODY_MARKER)
        .send()
        .await
        .expect("send the real authenticated hook");
    assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
    assert_eq!(
        response.text().await.expect("the static hook response"),
        r#"{"status":"started"}"#
    );

    wait_for_pass(&database_url, &receiver).await;
    let deliveries = receiver.requests();
    assert_eq!(deliveries.len(), 1);
    assert!(!deliveries[0].body_text().contains(HOOK_BODY_MARKER));
    assert_eq!(fixture.double.requests().len(), 1);

    child.interrupt();
    let output = tokio::task::spawn_blocking(move || child.output())
        .await
        .expect("join output collection");
    assert!(
        output.status.success(),
        "adapter-job did not stop cleanly: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    for bytes in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(bytes).contains(HOOK_BODY_MARKER));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr
            .matches("adapter.job.hook-listening address=")
            .count(),
        1
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("hook-listening"));
}

#[tokio::test]
async fn partial_request_head_is_force_closed_on_real_cli_shutdown() {
    partial_head_shutdown_case(false).await;
}

/// SIGTERM, the signal service managers send, takes the same bounded drain
/// and reports the same closed fault as Ctrl+C.
#[tokio::test]
async fn partial_request_head_is_force_closed_on_real_cli_sigterm() {
    partial_head_shutdown_case(true).await;
}

async fn partial_head_shutdown_case(terminate: bool) {
    let fixture =
        JobFixture::start(PAGE_SCRIPT, vec![(200, reply_page_end())], Edits::Ordered).await;
    configure_hook(&fixture, 60_000, 1);
    let database_url = isolated_database_url().await;
    let receiver = FixtureReceiver::start(vec![Scripted::Acknowledge {
        run_id: Some("unused-shutdown-run".to_string()),
    }])
    .await;
    let mut child = ManagedChild::spawn(&database_url, &fixture, &receiver.url);
    let address = wait_for_listener(&mut child).await;

    let mut partial = TcpStream::connect(address).expect("connect a partial-header client");
    partial
        .write_all(b"POST /hooks/kobo HTTP/1.1\r\nHost: loopback\r\nX-Stalled: ")
        .expect("write an intentionally incomplete request head");
    let barrier = registry_platform_httputil::reqwest_client()
        .get(format!("http://{address}/accepted-after-partial"))
        .send()
        .await
        .expect("the real accept loop continues past the partial connection");
    assert_eq!(barrier.status(), reqwest::StatusCode::NOT_FOUND);
    barrier
        .bytes()
        .await
        .expect("the accept-loop barrier response drains");

    if terminate {
        child.terminate();
    } else {
        child.interrupt();
    }
    child.wait_for_exit(Duration::from_secs(15)).await;
    drop(partial);
    let output = tokio::task::spawn_blocking(move || child.output())
        .await
        .expect("join output collection");
    assert!(
        output.status.success(),
        "a forced ingress shutdown is logged and the process still exits with status 0: {:?}",
        output.status
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr.matches("adapter.job.hook-shutdown-timeout").count(),
        1
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("hook-shutdown-timeout"));
}

#[tokio::test]
async fn a_hook_during_a_running_cli_pass_starts_one_follow_up_pass() {
    let fixture =
        JobFixture::start(PAGE_SCRIPT, vec![(200, reply_page_end())], Edits::Ordered).await;
    configure_hook(&fixture, 60_000, 2);
    let database_url = isolated_database_url().await;
    let receiver = HoldingReceiver::start().await;
    let mut child = ManagedChild::spawn(&database_url, &fixture, &receiver.url);
    let address = wait_for_listener(&mut child).await;
    let authorization = format!("Basic {}", STANDARD.encode("kobo:synthetic-hook-password"));

    let started = registry_platform_httputil::reqwest_client()
        .post(format!("http://{address}/hooks/kobo"))
        .header(reqwest::header::AUTHORIZATION, &authorization)
        .send()
        .await
        .expect("start the real hook pass");
    assert_eq!(started.status(), reqwest::StatusCode::ACCEPTED);
    assert_eq!(started.text().await.unwrap(), r#"{"status":"started"}"#);
    receiver.wait_for_request().await;
    assert!(
        child.try_wait().is_none(),
        "the pass remains observably running"
    );

    let joined = registry_platform_httputil::reqwest_client()
        .post(format!("http://{address}/hooks/kobo"))
        .header(reqwest::header::AUTHORIZATION, authorization)
        .send()
        .await
        .expect("join the running real hook pass");
    assert_eq!(joined.status(), reqwest::StatusCode::ACCEPTED);
    assert_eq!(joined.text().await.unwrap(), r#"{"status":"joined"}"#);
    assert_eq!(fixture.double.requests().len(), 1);
    assert_eq!(receiver.request_count(), 1);

    receiver.release();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let client = connect(&database_url).await;
            if client
                .query_opt(
                    "SELECT last_pass_at FROM adapter_job_state WHERE job_id = $1",
                    &[&"case-daily"],
                )
                .await
                .ok()
                .flatten()
                .is_some_and(|row| row.get::<_, Option<SystemTime>>(0).is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the released pass persists");
    tokio::time::timeout(Duration::from_secs(20), async {
        while fixture.double.requests().len() < 2 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the hook that joined the running pass starts one follow-up pass");
    assert_eq!(
        receiver.request_count(),
        1,
        "the follow-up pass rereads the source; the delivered item is not resent"
    );
    child.interrupt();
    let output = tokio::task::spawn_blocking(move || child.output())
        .await
        .expect("join output collection");
    assert!(
        output.status.success(),
        "adapter-job did not stop cleanly: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn lost_hook_is_reconciled_by_the_real_cli_interval() {
    let fixture =
        JobFixture::start(PAGE_SCRIPT, vec![(200, reply_page_end())], Edits::Ordered).await;
    configure_hook(&fixture, 250, 1);
    let database_url = isolated_database_url().await;
    let receiver = FixtureReceiver::start(vec![Scripted::Acknowledge {
        run_id: Some("interval-run".to_string()),
    }])
    .await;
    let mut child = ManagedChild::spawn(&database_url, &fixture, &receiver.url);
    let _address = wait_for_listener(&mut child).await;

    wait_for_pass(&database_url, &receiver).await;
    assert_eq!(fixture.double.requests().len(), 1);
    assert_eq!(receiver.requests().len(), 1);

    child.interrupt();
    let output = tokio::task::spawn_blocking(move || child.output())
        .await
        .expect("join output collection");
    assert!(
        output.status.success(),
        "adapter-job did not stop cleanly: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn scrape(port: u16) -> String {
    registry_platform_httputil::reqwest_client()
        .get(format!("http://127.0.0.1:{port}/metrics"))
        .send()
        .await
        .expect("scrape the job metrics listener")
        .text()
        .await
        .expect("the scrape body is text")
}

#[tokio::test]
async fn the_loop_serves_item_state_pass_age_and_hook_refusal_metrics() {
    let fixture =
        JobFixture::start(PAGE_SCRIPT, vec![(200, reply_page_end())], Edits::Ordered).await;
    configure_hook(&fixture, 250, 1);
    let metrics_port = registry_platform_testing::ReservedPort::new();
    let port = metrics_port.port();
    let mut runtime: Value =
        serde_json::from_slice(&std::fs::read(&fixture.runtime).expect("read the runtime"))
            .expect("the runtime is JSON");
    runtime["metricsListener"] = json!({"bind": format!("127.0.0.1:{port}")});
    std::fs::write(
        &fixture.runtime,
        serde_json::to_vec_pretty(&runtime).expect("render the runtime"),
    )
    .expect("write the runtime");
    let database_url = isolated_database_url().await;
    let receiver = FixtureReceiver::start(vec![Scripted::Acknowledge {
        run_id: Some("metrics-run".to_string()),
    }])
    .await;
    let mut child =
        ManagedChild::spawn_in_posture(&database_url, &fixture, &receiver.url, "development");
    let address = wait_for_listener(&mut child).await;
    wait_for_pass(&database_url, &receiver).await;

    // An unknown hook path is refused and counted by reason.
    let refused = registry_platform_httputil::reqwest_client()
        .post(format!("http://{address}/hooks/unknown"))
        .send()
        .await
        .expect("send the unknown hook");
    assert_eq!(refused.status(), reqwest::StatusCode::NOT_FOUND);
    assert_eq!(refused.headers()["registry-posture"], "development");
    let metrics = registry_platform_httputil::reqwest_client()
        .get(format!("http://127.0.0.1:{port}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics.headers()["registry-posture"], "development");

    let body = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let body = scrape(port).await;
            if body.contains("adapter_job_last_successful_pass_age_seconds ") {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("a settled pass is reported");
    assert!(
        body.contains("adapter_job_items{state=\"acknowledged\"} 1"),
        "{body}"
    );
    assert!(
        body.contains("adapter_job_items{state=\"pending\"} 0"),
        "{body}"
    );
    assert!(
        body.contains("adapter_job_items{state=\"held\"} 0"),
        "{body}"
    );
    assert!(
        body.contains("adapter_job_hook_refusals_total{reason=\"not-found\"} 1"),
        "{body}"
    );

    child.interrupt();
    let output = tokio::task::spawn_blocking(move || child.output())
        .await
        .expect("join output collection");
    assert!(
        output.status.success(),
        "adapter-job did not stop cleanly: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
