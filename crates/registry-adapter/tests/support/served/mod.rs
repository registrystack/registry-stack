// SPDX-License-Identifier: Apache-2.0

//! The served-binary harness: one running `adapter` process over its own
//! audit journal file and, unless a test starts it without one, its own
//! PostgreSQL schema, the token signer for it, and the committed DHIS2
//! Tracker fixtures. A process with a database needs
//! `ADAPTER_TEST_DATABASE_URL`.

#[path = "../upstream/mod.rs"]
pub mod upstream;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use registry_platform_oidc::call_context::CallContextSigner;
use registry_platform_testing::{
    access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key,
};
use serde_json::{json, Value};

pub const ISSUER: &str = "http://127.0.0.1:9";
pub const AUDIENCE: &str = "registry-adapter-test";
pub const USERNAME: &str = "synthetic-reader";
pub const PASSWORD: &str = "synthetic-password";
/// Exactly 32 bytes, the cursor key length.
const CURSOR_KEY: &str = "synthetic-cursor-key-0123456789!";
/// The audit hash key: at least the 32 bytes the writer's key needs.
pub const AUDIT_KEY: &str = "synthetic-audit-hash-key-0123456789abcdef";
const DEFAULT_RUNTIME_ID: &str = "dhis2-tracker-test";
/// The subject the default token carries.
pub const SUBJECT: &str = "synthetic-caller";
/// A second client the runtime admits, for tests that present one
/// subject's cursor or key through another acting client.
pub const SECOND_CLIENT: &str = "synthetic-second-client";

/// The runtime config's endpoint credential lines for the Basic kind the
/// example pack declares.
const BASIC_CREDENTIAL: &str = "      type: basic
      usernameRef: secret:env/TEST_UPSTREAM_USERNAME
      passwordRef: secret:env/TEST_UPSTREAM_PASSWORD
";

/// How long a presence assertion waits for a line the adapter logs while
/// answering a request.
pub const STDERR_WAIT: Duration = Duration::from_secs(10);

static NEXT_SCHEMA: AtomicU32 = AtomicU32::new(0);

/// The PostgreSQL store a served process runs over.
#[derive(Clone, Copy, Debug)]
pub enum Store<'a> {
    /// A fresh schema of its own.
    Fresh,
    /// An existing schema another deployment already wrote.
    Shared(&'a str),
    /// No `database` block at all: a deployment that keeps no state.
    Absent,
}

/// Where a served process writes its audit journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditSink {
    /// A durable file in the process's private directory.
    File,
    /// Standard output with writes shut down before the child starts.
    ClosedStdout,
}

/// The committed fixture directory for the DHIS2 Tracker pack. A fixture is
/// test data, not configuration, so it is read without a config envelope.
#[allow(
    clippy::disallowed_methods,
    reason = "the test reads a committed example, pack or fixture to build its input; it reads no operator configuration"
)]
pub fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/fixtures/dhis2-tracker")
        .join(format!("{name}.yaml"));
    let text = std::fs::read_to_string(&path).expect("the committed fixture is readable");
    serde_norway::from_str(&text).expect("the fixture is YAML")
}

/// The status and body of the first scripted upstream reply of one
/// committed fixture.
pub fn capture(name: &str) -> (u16, String) {
    let document = fixture(name);
    let response = &document["entries"][0]["upstream"][0]["response"];
    let status = u16::try_from(response["status"].as_u64().expect("status")).expect("status");
    (status, response["body"].to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Listener {
    Service,
    Metrics,
}

/// The adapter's stderr, drained on its own thread so a chatty adapter never
/// blocks on a full pipe. The thread also reports the port from the
/// adapter's listener announcements. The facade binds port 0, so the
/// harness never hands out a facade port that another process can take first.
pub struct StderrLog {
    text: Arc<Mutex<String>>,
    reader: Option<JoinHandle<()>>,
    // Behind a lock only so `Served` stays `Sync` for tests that share it.
    listening: Mutex<Receiver<(Listener, u16)>>,
}

impl StderrLog {
    pub fn drain(child: &mut Child) -> Self {
        let pipe = child.stderr.take().expect("the adapter stderr is piped");
        let text = Arc::new(Mutex::new(String::new()));
        let (sender, listening) = mpsc::channel();
        let collected = Arc::clone(&text);
        let reader = std::thread::spawn(move || {
            let mut pipe = BufReader::new(pipe);
            let mut line = Vec::new();
            while pipe
                .read_until(b'\n', &mut line)
                .expect("read the adapter stderr")
                > 0
            {
                let decoded = String::from_utf8_lossy(&line);
                collected
                    .lock()
                    .expect("the stderr log lock")
                    .push_str(&decoded);
                if let Some(event) = listener_announcement(&decoded) {
                    // The receiver is gone only once the test dropped `Served`.
                    let _ = sender.send(event);
                }
                line.clear();
            }
        });
        Self {
            text,
            reader: Some(reader),
            listening: Mutex::new(listening),
        }
    }

    /// A point-in-time copy of what the drain thread has read so far. A line
    /// the child wrote may still be in the pipe, so a presence assertion
    /// uses [`StderrLog::wait_for`] instead.
    pub fn snapshot(&self) -> String {
        self.text.lock().expect("the stderr log lock").clone()
    }

    /// Wait until the captured text contains `needle` and return it; panics
    /// with the captured text once `within` passes without it.
    pub fn wait_for(&self, needle: &str, within: Duration) -> String {
        let deadline = Instant::now() + within;
        loop {
            let text = self.snapshot();
            if text.contains(needle) {
                return text;
            }
            if Instant::now() >= deadline {
                panic!(
                    "stderr never contained {needle:?} within {within:?}; captured stderr:\n{text}"
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn listening(&mut self) -> &Receiver<(Listener, u16)> {
        self.listening.get_mut().expect("the listening lock")
    }

    /// Refuse a readiness announcement while startup is expected to be blocked.
    pub fn assert_not_listening(&mut self) {
        assert!(
            self.listening().try_recv().is_err(),
            "the adapter started serving"
        );
    }

    /// Collect stderr from a child that exited without announcing a listener.
    pub fn await_refusal(&mut self, child: &mut Child) -> String {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().expect("poll the adapter") {
                assert!(!status.success(), "the adapter exited successfully");
                let stderr = self.read_to_end();
                self.assert_not_listening();
                return stderr;
            }
            self.assert_not_listening();
            assert!(
                Instant::now() < deadline,
                "the adapter never exited: {}",
                self.snapshot()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Take the bound service port from the facade or payments-only ready line.
    pub fn wait_for_service(&mut self, child: &mut Child) -> u16 {
        self.wait_for_listener(child, Listener::Service)
    }

    fn wait_for_listener(&mut self, child: &mut Child, expected: Listener) -> u16 {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok((listener, port)) = self.listening().recv_timeout(Duration::from_millis(100))
            {
                assert_eq!(listener, expected, "unexpected listener announcement");
                return port;
            }
            if let Some(status) = child.try_wait().expect("poll the adapter") {
                let stderr = self.read_to_end();
                panic!("the adapter exited ({status}) before {expected:?} bound: {stderr}");
            }
            assert!(
                Instant::now() < deadline,
                "the adapter never announced {expected:?}: {}",
                self.snapshot()
            );
        }
    }

    /// Everything the adapter wrote, once it has exited and the pipe closed.
    pub(super) fn read_to_end(&mut self) -> String {
        if let Some(reader) = self.reader.take() {
            reader.join().expect("the stderr reader finishes");
        }
        self.text.lock().expect("the stderr log lock").clone()
    }
}

/// The listener and port the adapter announces after a successful bind.
fn listener_announcement(line: &str) -> Option<(Listener, u16)> {
    let event: Value = serde_json::from_str(line.trim()).ok()?;
    let fields = &event["fields"];
    let listener = match fields["message"].as_str()? {
        "listening" | "payment listener ready" => Listener::Service,
        "serving metrics" => Listener::Metrics,
        _ => return None,
    };
    let address = std::net::SocketAddr::from_str(fields["address"].as_str()?).ok()?;
    Some((listener, address.port()))
}

/// One running `adapter` process over its own audit journal and schema,
/// with the token signer for it.
pub struct Served {
    child: Child,
    /// The bound port, known once the adapter reports that it is listening.
    pub port: u16,
    /// The PostgreSQL URL, empty for a process started without a database.
    pub database: String,
    /// The active audit journal file.
    pub audit_path: std::path::PathBuf,
    key: registry_platform_crypto::PrivateJwk,
    stderr: StderrLog,
    _directory: tempfile::TempDir,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(super) async fn schema_url() -> String {
    let base = std::env::var("ADAPTER_TEST_DATABASE_URL")
        .expect("ADAPTER_TEST_DATABASE_URL names a disposable PostgreSQL test server");
    let serial = NEXT_SCHEMA.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the test clock is after the Unix epoch")
        .as_nanos();
    let schema = format!("adapter_served_{nanos}_{serial}");
    let (client, connection) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect the adapter test database");
    tokio::spawn(connection);
    client
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .expect("create an isolated schema");
    let separator = if base.contains('?') { '&' } else { '?' };
    let url = format!("{base}{separator}options=-csearch_path%3D{schema}");
    tokio_postgres::Config::from_str(&url).expect("the scoped url parses");
    url
}

/// Every line of the audit journal at `path`, parsed. A missing or
/// unreadable file fails the test, so an assertion that some entry is absent
/// never passes on a journal that is not there.
pub fn audit_entries(path: &Path) -> Vec<Value> {
    read_audit_file(path)
        .lines()
        .map(|line| serde_json::from_str(line).expect("an audit line is JSON"))
        .collect()
}

/// The audit journal at `path`, which a started facade with the file
/// destination has created.
fn read_audit_file(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| {
        panic!(
            "the audit journal at {} could not be read: {error}",
            path.display()
        )
    })
}

fn private_directory() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt as _;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap()
}

impl Served {
    /// The committed DHIS2 Tracker example project.
    pub fn example_project() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/adapter/examples/dhis2-tracker")
    }

    /// The maintained profile the example project pins.
    pub fn example_profile() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/profiles/breg-records/profile.yaml")
    }

    /// The committed GovStack example project: the built-in Consultation
    /// facade over the dhis2-tracker pack.
    pub fn govstack_project() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/examples/dhis2-consultation")
    }

    /// The maintained pack the example project pins.
    pub fn example_pack() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/packs/dhis2-tracker/pack.yaml")
    }

    pub async fn start(upstream_url: &str) -> Self {
        Self::start_with_project(upstream_url, &Self::example_project()).await
    }

    pub(super) async fn start_with_call_context(
        upstream_url: &str,
        posture: Option<&str>,
    ) -> (Self, CallContextSigner) {
        Self::start_with_pack_and_call_context(
            upstream_url,
            &Self::example_project(),
            None,
            "tracker",
            BASIC_CREDENTIAL,
            posture,
        )
        .await
    }

    pub(super) async fn start_with_pack_and_call_context(
        upstream_url: &str,
        project: &Path,
        pack: Option<&Path>,
        endpoint: &str,
        credential: &str,
        posture: Option<&str>,
    ) -> (Self, CallContextSigner) {
        // The verifier loads the public set once at startup.
        let keys = private_directory();
        let (config, signer) = Self::call_context_config(keys.path());
        let mut served = Self::spawn_in_posture(
            upstream_url,
            project,
            pack,
            endpoint,
            CURSOR_KEY,
            &[],
            &format!("cursorKeyRef: secret:env/TEST_CURSOR_KEY\n{config}"),
            credential,
            86_400,
            DEFAULT_RUNTIME_ID,
            Store::Fresh,
            posture,
            access_token_test_key(jsonwebtoken::Algorithm::ES256),
            None,
            AuditSink::File,
        )
        .await;
        served.wait_until_listening();
        (served, signer)
    }

    pub(super) fn call_context_config(keys: &Path) -> (String, CallContextSigner) {
        use std::os::unix::fs::PermissionsExt as _;

        let key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let signer = CallContextSigner::from_private_jwk("https://session.example.test", key)
            .expect("fixture context signer");
        let document = keys.join("session");
        std::fs::write(
            &document,
            json!({"keys": [signer.public_jwk()]}).to_string(),
        )
        .expect("write the public context key set");
        std::fs::set_permissions(document, std::fs::Permissions::from_mode(0o600))
            .expect("restrict the public context key set to the fixture owner");
        let config = format!(
            r#"secretProviders:
  environment: {{}}
  file:
    root: {}
authentication:
  callContext:
    trustDomain: {}
    jwksSource:
      type: static
      documentRef: secret:file/session
"#,
            json!(keys),
            signer.trust_domain()
        );
        (config, signer)
    }

    /// Start one logical deployment, optionally sharing an existing test
    /// schema with another running deployment.
    pub async fn start_for_deployment(
        upstream_url: &str,
        project: &Path,
        runtime_id: &str,
        database: Option<&str>,
    ) -> Self {
        Self::start_for_deployment_endpoint(upstream_url, project, "tracker", runtime_id, database)
            .await
    }

    /// Start one logical deployment with the runtime endpoint id the local
    /// project declares.
    pub async fn start_for_deployment_endpoint(
        upstream_url: &str,
        project: &Path,
        endpoint: &str,
        runtime_id: &str,
        database: Option<&str>,
    ) -> Self {
        let mut served = Self::spawn_config_for_deployment(
            upstream_url,
            project,
            endpoint,
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            BASIC_CREDENTIAL,
            86_400,
            runtime_id,
            database,
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// Start one logical deployment over an existing schema and return the
    /// stderr of an artifact that the durable startup fence refuses.
    pub async fn refusal_for_deployment(
        upstream_url: &str,
        project: &Path,
        runtime_id: &str,
        database: &str,
    ) -> String {
        let mut served = Self::spawn_config_for_deployment(
            upstream_url,
            project,
            "tracker",
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            BASIC_CREDENTIAL,
            86_400,
            runtime_id,
            Some(database),
        )
        .await;
        served.await_refusal()
    }

    /// Start with an explicit exact-response custody window.
    pub async fn start_with_retention(upstream_url: &str, seconds: u64) -> Self {
        let mut served = Self::spawn_config(
            upstream_url,
            &Self::example_project(),
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            BASIC_CREDENTIAL,
            seconds,
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// Start over the project directory at `project`.
    pub async fn start_with_project(upstream_url: &str, project: &Path) -> Self {
        let mut served = Self::spawn_with_project(upstream_url, project, CURSOR_KEY).await;
        served.wait_until_listening();
        served
    }

    /// Start over `project` with the metrics listener on `metrics_port`.
    pub async fn start_with_metrics(upstream_url: &str, project: &Path, metrics_port: u16) -> Self {
        let cursor_lines = format!(
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\nmetricsListener:\n  bind: 127.0.0.1:{metrics_port}\n"
        );
        let mut served = Self::spawn_config(
            upstream_url,
            project,
            CURSOR_KEY,
            &[],
            &cursor_lines,
            BASIC_CREDENTIAL,
            86_400,
        )
        .await;
        served.wait_until_listening();
        // The facade announces its own bind before it binds the metrics socket.
        assert_eq!(served.wait_for_listener(Listener::Metrics), metrics_port);
        served
    }

    /// Start over `project` with an explicit exact-response custody window.
    pub async fn start_with_project_retention(
        upstream_url: &str,
        project: &Path,
        seconds: u64,
    ) -> Self {
        let mut served = Self::spawn_config(
            upstream_url,
            project,
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            BASIC_CREDENTIAL,
            seconds,
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// Start over `project` with the runtime config's endpoint credential
    /// written as `credential` (the lines under `credential:`, indented six
    /// spaces, each ending in a newline).
    pub async fn start_with_credential(
        upstream_url: &str,
        project: &Path,
        credential: &str,
    ) -> Self {
        let mut served = Self::spawn_config(
            upstream_url,
            project,
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            credential,
            86_400,
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// Start over `project` with an explicit endpoint id and runtime
    /// credential. This keeps source-specific projects on the same real
    /// serving path while leaving authentication fully enabled.
    pub async fn start_with_pack_endpoint_and_credential(
        upstream_url: &str,
        project: &Path,
        pack: &Path,
        endpoint: &str,
        credential: &str,
    ) -> Self {
        let mut served = Self::spawn_config_for_deployment_with_pack(
            upstream_url,
            project,
            Some(pack),
            endpoint,
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            credential,
            86_400,
            DEFAULT_RUNTIME_ID,
            None,
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// Start over an explicit pack, sharing an existing test schema with
    /// an earlier deployment of the same runtime id.
    pub async fn start_with_pack_endpoint_credential_and_database(
        upstream_url: &str,
        project: &Path,
        pack: &Path,
        endpoint: &str,
        credential: &str,
        database: &str,
    ) -> Self {
        let mut served = Self::spawn_config_for_deployment_with_pack(
            upstream_url,
            project,
            Some(pack),
            endpoint,
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            credential,
            86_400,
            DEFAULT_RUNTIME_ID,
            Some(database),
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// Start over `project` and return the stderr of an adapter that
    /// refuses to start; panics when it starts, or never exits.
    pub async fn refusal_with_project(upstream_url: &str, project: &Path) -> String {
        Self::refusal_with_cursor_key(upstream_url, project, CURSOR_KEY).await
    }

    /// As [`Self::refusal_with_project`], with `cursor_key` as the cursor
    /// key secret.
    pub async fn refusal_with_cursor_key(
        upstream_url: &str,
        project: &Path,
        cursor_key: &str,
    ) -> String {
        let mut served = Self::spawn_with_project(upstream_url, project, cursor_key).await;
        served.await_refusal()
    }

    /// As [`Self::refusal_with_project`], with the upstream username
    /// secret left out of the adapter's environment.
    pub async fn refusal_without_upstream_username(upstream_url: &str, project: &Path) -> String {
        let mut served = Self::spawn_inner(
            upstream_url,
            project,
            CURSOR_KEY,
            &["TEST_UPSTREAM_USERNAME"],
        )
        .await;
        served.await_refusal()
    }

    /// As [`Self::refusal_with_project`], with `cursor_lines` as the
    /// runtime config's cursor members.
    pub async fn refusal_with_cursor_config(
        upstream_url: &str,
        project: &Path,
        cursor_lines: &str,
    ) -> String {
        let mut served = Self::spawn_config(
            upstream_url,
            project,
            CURSOR_KEY,
            &[],
            cursor_lines,
            BASIC_CREDENTIAL,
            86_400,
        )
        .await;
        served.await_refusal()
    }

    async fn spawn_with_project(upstream_url: &str, project: &Path, cursor_key: &str) -> Self {
        Self::spawn_inner(upstream_url, project, cursor_key, &[]).await
    }

    async fn spawn_inner(
        upstream_url: &str,
        project: &Path,
        cursor_key: &str,
        omitted_env: &[&str],
    ) -> Self {
        Self::spawn_config(
            upstream_url,
            project,
            cursor_key,
            omitted_env,
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            BASIC_CREDENTIAL,
            86_400,
        )
        .await
    }

    /// `cursor_lines` are the runtime config's cursor members, verbatim.
    async fn spawn_config(
        upstream_url: &str,
        project: &Path,
        cursor_key: &str,
        omitted_env: &[&str],
        cursor_lines: &str,
        credential: &str,
        response_retention_seconds: u64,
    ) -> Self {
        Self::spawn_config_for_deployment(
            upstream_url,
            project,
            "tracker",
            cursor_key,
            omitted_env,
            cursor_lines,
            credential,
            response_retention_seconds,
            DEFAULT_RUNTIME_ID,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_config_for_deployment(
        upstream_url: &str,
        project: &Path,
        endpoint: &str,
        cursor_key: &str,
        omitted_env: &[&str],
        cursor_lines: &str,
        credential: &str,
        response_retention_seconds: u64,
        runtime_id: &str,
        database: Option<&str>,
    ) -> Self {
        Self::spawn_config_for_deployment_with_pack(
            upstream_url,
            project,
            None,
            endpoint,
            cursor_key,
            omitted_env,
            cursor_lines,
            credential,
            response_retention_seconds,
            runtime_id,
            database,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_config_for_deployment_with_pack(
        upstream_url: &str,
        project: &Path,
        pack: Option<&Path>,
        endpoint: &str,
        cursor_key: &str,
        omitted_env: &[&str],
        cursor_lines: &str,
        credential: &str,
        response_retention_seconds: u64,
        runtime_id: &str,
        database: Option<&str>,
    ) -> Self {
        Self::spawn_in_posture(
            upstream_url,
            project,
            pack,
            endpoint,
            cursor_key,
            omitted_env,
            cursor_lines,
            credential,
            response_retention_seconds,
            runtime_id,
            database.map_or(Store::Fresh, Store::Shared),
            None,
            access_token_test_key(jsonwebtoken::Algorithm::ES256),
            None,
            AuditSink::File,
        )
        .await
    }

    pub async fn start_development(upstream_url: &str) -> Self {
        Self::start_in_posture_with_key(
            upstream_url,
            Some("development"),
            access_token_test_key(jsonwebtoken::Algorithm::ES256),
        )
        .await
    }

    pub async fn start_in_posture_with_key(
        upstream_url: &str,
        posture: Option<&str>,
        key: registry_platform_crypto::PrivateJwk,
    ) -> Self {
        Self::start_in_posture_with_config(
            upstream_url,
            posture,
            key,
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
        )
        .await
    }

    async fn start_in_posture_with_config(
        upstream_url: &str,
        posture: Option<&str>,
        key: registry_platform_crypto::PrivateJwk,
        config: &str,
    ) -> Self {
        let mut served = Self::spawn_in_posture(
            upstream_url,
            &Self::example_project(),
            None,
            "tracker",
            CURSOR_KEY,
            &[],
            config,
            BASIC_CREDENTIAL,
            86_400,
            DEFAULT_RUNTIME_ID,
            Store::Fresh,
            posture,
            key,
            None,
            AuditSink::File,
        )
        .await;
        served.wait_until_listening();
        served
    }

    pub async fn start_with_partner(
        upstream_url: &str,
        partner: &registry_platform_crypto::PrivateJwk,
    ) -> Self {
        let mut served = Self::spawn_in_posture(
            upstream_url, &Self::example_project(), None, "tracker", CURSOR_KEY, &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            "      type: basic\n      usernameRef: secret:env/TEST_UPSTREAM_USERNAME\n      passwordRef: secret:env/TEST_UPSTREAM_PASSWORD\n",
            86_400, DEFAULT_RUNTIME_ID, Store::Fresh, Some("development"),
            access_token_test_key(jsonwebtoken::Algorithm::ES256), Some(partner),
            AuditSink::File,
        ).await;
        served.wait_until_listening();
        served
    }

    /// Start over an explicit pack with no `database` block: a deployment
    /// that serves only reads and keeps no state.
    pub async fn start_without_database(
        upstream_url: &str,
        project: &Path,
        pack: &Path,
        endpoint: &str,
        credential: &str,
    ) -> Self {
        let mut served = Self::spawn_stateless(
            upstream_url,
            project,
            pack,
            endpoint,
            credential,
            AuditSink::File,
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// Start a project that serves only reads over an explicit pack, with a
    /// `database` block whose URL is `database_url`: a deployment that
    /// declares a database it does not need.
    pub async fn start_read_only_declaring_database(
        upstream_url: &str,
        project: &Path,
        pack: &Path,
        endpoint: &str,
        credential: &str,
        database_url: &str,
    ) -> Self {
        let mut served = Self::spawn_in_posture(
            upstream_url,
            project,
            Some(pack),
            endpoint,
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            credential,
            86_400,
            DEFAULT_RUNTIME_ID,
            Store::Shared(database_url),
            None,
            access_token_test_key(jsonwebtoken::Algorithm::ES256),
            None,
            AuditSink::File,
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// As [`Self::start_without_database`], auditing to a standard output
    /// whose write side is already shut down.
    pub async fn start_without_database_auditing_to_closed_stdout(
        upstream_url: &str,
        project: &Path,
        pack: &Path,
        endpoint: &str,
        credential: &str,
    ) -> Self {
        let mut served = Self::spawn_stateless(
            upstream_url,
            project,
            pack,
            endpoint,
            credential,
            AuditSink::ClosedStdout,
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// Start the read-only `project` with no `database` block, auditing to a
    /// standard output whose write side is shut down. The journal reads
    /// ready until its first entry fails.
    pub async fn start_with_project_auditing_to_closed_stdout(
        upstream_url: &str,
        project: &Path,
    ) -> Self {
        let mut served = Self::spawn_in_posture(
            upstream_url,
            project,
            None,
            "tracker",
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            BASIC_CREDENTIAL,
            86_400,
            DEFAULT_RUNTIME_ID,
            Store::Absent,
            None,
            access_token_test_key(jsonwebtoken::Algorithm::ES256),
            None,
            AuditSink::ClosedStdout,
        )
        .await;
        served.wait_until_listening();
        served
    }

    /// Start `project` with no `database` block and return the stderr of an
    /// adapter that refuses to start.
    pub async fn refusal_without_database(upstream_url: &str, project: &Path) -> String {
        let mut served = Self::spawn_in_posture(
            upstream_url,
            project,
            None,
            "tracker",
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            BASIC_CREDENTIAL,
            86_400,
            DEFAULT_RUNTIME_ID,
            Store::Absent,
            None,
            access_token_test_key(jsonwebtoken::Algorithm::ES256),
            None,
            AuditSink::File,
        )
        .await;
        served.await_refusal()
    }

    pub(super) async fn spawn_stateless(
        upstream_url: &str,
        project: &Path,
        pack: &Path,
        endpoint: &str,
        credential: &str,
        sink: AuditSink,
    ) -> Self {
        Self::spawn_in_posture(
            upstream_url,
            project,
            Some(pack),
            endpoint,
            CURSOR_KEY,
            &[],
            "cursorKeyRef: secret:env/TEST_CURSOR_KEY\n",
            credential,
            86_400,
            DEFAULT_RUNTIME_ID,
            Store::Absent,
            None,
            access_token_test_key(jsonwebtoken::Algorithm::ES256),
            None,
            sink,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_in_posture(
        upstream_url: &str,
        project: &Path,
        pack: Option<&Path>,
        endpoint: &str,
        cursor_key: &str,
        omitted_env: &[&str],
        cursor_lines: &str,
        credential: &str,
        response_retention_seconds: u64,
        runtime_id: &str,
        store: Store<'_>,
        posture: Option<&str>,
        key: registry_platform_crypto::PrivateJwk,
        partner: Option<&registry_platform_crypto::PrivateJwk>,
        sink: AuditSink,
    ) -> Self {
        let database = match store {
            Store::Shared(database) => database.to_owned(),
            Store::Fresh => schema_url().await,
            Store::Absent => String::new(),
        };
        let jwks = jwks_from_private_jwk(&key).to_string();
        let insecure_issuer = if posture == Some("development") {
            "      allowInsecureHttp: true\n"
        } else {
            ""
        };
        let partner_entry = partner.map_or_else(String::new, |_| format!(
            "    partner:\n      issuer: https://partner.example.test\n      audience: {AUDIENCE}\n      jwksSource: {{type: static, documentRef: 'secret:env/TEST_PARTNER_JWKS'}}\n      allowedClients: [partner-client]\n      scopeClaim: scp\n"
        ));
        let directory = private_directory();
        let runtime = directory.path().join("runtime.yaml");
        let audit_directory = directory.path().join("audit");
        {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&audit_directory)
                .expect("create the private audit directory");
        }
        let audit_path = audit_directory.join("audit.jsonl");
        let store_lines = if database.is_empty() {
            String::new()
        } else {
            "database:\n  runtimeUrlRef: secret:env/TEST_DB_URL\n  migrationUrlRef: secret:env/TEST_DB_URL\n  transport: loopback-plaintext\n".to_owned()
        };
        let idempotency_lines = if database.is_empty() {
            String::new()
        } else {
            format!("idempotency:\n  responseRetentionSeconds: {response_retention_seconds}\n")
        };
        let audit_lines = match sink {
            AuditSink::File => format!("  path: {}\n  retentionDays: 90\n", audit_path.display()),
            AuditSink::ClosedStdout => "  destination: stdout\n".to_owned(),
        };
        std::fs::write(
            &runtime,
            format!(
                r#"apiVersion: id.registrystack.org/formats/adapter/runtime/v1alpha1
kind: AdapterRuntimeConfig
id: {runtime_id}
endpoints:
  - endpoint: {endpoint}
    baseUrl: {upstream_url}
    credential:
{credential}listener:
  bind: 127.0.0.1:0
{store_lines}oidc:
  issuers:
    primary:
      issuer: {ISSUER}
      audience: {AUDIENCE}
{insecure_issuer}      jwksSource:
        type: static
        documentRef: secret:env/TEST_JWKS
      allowedClients:
      - synthetic-client
      - {SECOND_CLIENT}
{partner_entry}allowedPrivateCidrs:
  - 192.168.0.0/16
audit:
  hashKeyRef: secret:env/TEST_AUDIT_KEY
{audit_lines}{idempotency_lines}{cursor_lines}"#
            ),
        )
        .expect("write the runtime config");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_adapter"));
        command
            .args(["serve", "--runtime-config"])
            .arg(&runtime)
            .arg("--project")
            .arg(project)
            .env_remove("REGISTRY_STACK_POSTURE");
        if let Some(posture) = posture {
            command.args(["--posture", posture]);
        }
        if let Some(partner) = partner {
            command.env(
                "TEST_PARTNER_JWKS",
                jwks_from_private_jwk(partner).to_string(),
            );
        }
        // The example folder holds only the project; its profile and pack
        // are the maintained artifacts, passed by flag. A project directory
        // that carries its own pair is served from beside the project.
        if !project.join("pack.yaml").exists() {
            command.arg("--pack").arg(
                pack.map(Path::to_path_buf)
                    .unwrap_or_else(Self::example_pack),
            );
        }
        let project_text =
            std::fs::read_to_string(project.join("project.yaml")).expect("the project is readable");
        let uses_builtin_consultation = project_text
            .lines()
            .any(|line| line.trim_end() == "consultation:");
        if !uses_builtin_consultation && !project.join("profile.yaml").exists() {
            command.arg("--profile").arg(Self::example_profile());
        }
        command
            .env("TEST_UPSTREAM_USERNAME", USERNAME)
            .env("TEST_UPSTREAM_PASSWORD", PASSWORD)
            .env("TEST_DB_URL", &database)
            .env("TEST_JWKS", &jwks)
            .env("TEST_CURSOR_KEY", cursor_key)
            .env("TEST_AUDIT_KEY", AUDIT_KEY)
            .stdout(match sink {
                AuditSink::File => Stdio::null(),
                AuditSink::ClosedStdout => {
                    use std::os::fd::OwnedFd;
                    use std::os::unix::net::UnixStream;

                    // A concurrent fork can keep a pipe reader alive. Shut down
                    // the writer itself so the very first audit write fails.
                    let (_reader, writer) = UnixStream::pair().expect("audit stream pair");
                    writer
                        .shutdown(std::net::Shutdown::Both)
                        .expect("shut down the audit stream");
                    Stdio::from(OwnedFd::from(writer))
                }
            })
            .stderr(Stdio::piped());
        for name in omitted_env {
            command.env_remove(name);
        }
        let mut child = command.spawn().expect("the adapter binary starts");
        let stderr = StderrLog::drain(&mut child);
        Self {
            child,
            port: 0,
            database,
            audit_path,
            key,
            stderr,
            _directory: directory,
        }
    }

    /// The stderr of an adapter that refuses to start; panics when it
    /// starts, or never exits.
    pub(super) fn await_refusal(&mut self) -> String {
        self.stderr.await_refusal(&mut self.child)
    }

    /// Wait for this adapter's own `listening` line, so readiness never
    /// rests on whichever process happens to answer on a port.
    fn wait_until_listening(&mut self) {
        self.port = self.stderr.wait_for_service(&mut self.child);
    }

    fn wait_for_listener(&mut self, expected: Listener) -> u16 {
        self.stderr.wait_for_listener(&mut self.child, expected)
    }

    /// Stop the adapter and return what it wrote to stderr.
    pub fn stop_and_read_stderr(mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.stderr.read_to_end()
    }

    /// A point-in-time copy of the adapter's captured stderr for an assertion
    /// message. The drain thread remains active and the process keeps running,
    /// so a line the adapter just wrote may not be in it yet: assert presence
    /// with [`Served::wait_for_stderr`], and absence after
    /// [`Served::stop_and_read_stderr`].
    pub fn stderr_text(&self) -> String {
        self.stderr.snapshot()
    }

    /// Wait until the adapter's captured stderr contains `needle`, for a line
    /// the adapter logs while answering a request the test just made: the
    /// answer can reach the test before the drain thread has read the line.
    /// Returns the captured text; panics with it after `within`.
    pub fn wait_for_stderr(&self, needle: &str, within: Duration) -> String {
        self.stderr.wait_for(needle, within)
    }

    /// Run `sql` against the adapter's schema.
    pub async fn execute_sql(&self, sql: &str) {
        let (client, connection) = tokio_postgres::connect(&self.database, tokio_postgres::NoTls)
            .await
            .expect("connect the adapter schema");
        tokio::spawn(connection);
        client.batch_execute(sql).await.expect("run the statement");
    }

    /// Move the active audit file aside. The writer holds the file it opened
    /// and refuses to append once its path names something else, so every
    /// later entry fails and the writer stays stopped until a restart.
    pub fn break_audit(&self) {
        std::fs::rename(
            &self.audit_path,
            self.audit_path.with_extension("jsonl.moved"),
        )
        .expect("move the audit file aside");
    }

    /// Every audit journal entry written so far, in file order.
    pub fn audit_entries(&self) -> Vec<Value> {
        audit_entries(&self.audit_path)
    }

    /// Every event the audit journal holds so far, in file order: each
    /// entry's `record.events`, flattened.
    pub fn audit_events(&self) -> Vec<Value> {
        self.audit_entries()
            .iter()
            .flat_map(|entry| {
                entry["record"]["events"]
                    .as_array()
                    .cloned()
                    .expect("every audit entry holds its events")
            })
            .collect()
    }

    /// The `kind` of every audit journal event written so far, sorted by kind.
    pub async fn journal_kinds(&self) -> Vec<String> {
        let mut kinds: Vec<String> = self
            .audit_events()
            .iter()
            .map(|event| event["kind"].as_str().expect("an event kind").to_owned())
            .collect();
        kinds.sort();
        kinds
    }

    /// The whole audit journal, as one text.
    pub async fn journal_text(&self) -> String {
        read_audit_file(&self.audit_path)
    }

    /// The `detail` of every audit journal event of `kind`, oldest first; an
    /// event with no detail reads as an empty object.
    pub async fn journal_details(&self, kind: &str) -> Vec<Value> {
        self.audit_events()
            .into_iter()
            .filter(|event| event["kind"] == kind)
            .map(|event| event.get("detail").cloned().unwrap_or_else(|| json!({})))
            .collect()
    }

    /// Send one GET, give the adapter time to start the exchange, then drop
    /// the connection without reading the answer.
    pub fn get_and_disconnect(&self, path: &str, bearer: &str) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect");
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).expect("write");
        std::thread::sleep(Duration::from_millis(300));
    }

    pub fn token(&self, scope: &str) -> String {
        self.token_for(SUBJECT, scope)
    }

    /// A well-formed token signed by a key the adapter does not trust.
    pub fn forged_token() -> String {
        let other = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        sign_compact_jwt_with_key(
            &other,
            "at+jwt",
            "canary-resource-key",
            json!({"iss": ISSUER, "aud": AUDIENCE, "sub": "x", "scope": "records.read",
                   "exp": SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 300}),
        )
    }

    /// A token for `subject` holding `scope`.
    pub fn token_for(&self, subject: &str, scope: &str) -> String {
        self.token_with(subject, scope, json!({}))
    }

    /// A token for `subject` holding `scope`, with `extra` claims written
    /// over the standard ones (a client, an assertion issuer, a long `sub`).
    pub fn token_with(&self, subject: &str, scope: &str, extra: Value) -> String {
        self.token_with_key(subject, scope, extra, &self.key)
    }

    pub fn token_with_key(
        &self,
        subject: &str,
        scope: &str,
        extra: Value,
        key: &registry_platform_crypto::PrivateJwk,
    ) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("epoch")
            .as_secs();
        let mut claims = json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": subject,
            "client_id": "synthetic-client",
            "scope": scope,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": format!("jti-{now}-{}", NEXT_SCHEMA.fetch_add(1, Ordering::Relaxed)),
        });
        for (name, value) in extra.as_object().expect("extra claims are an object") {
            claims[name] = value.clone();
        }
        sign_compact_jwt_with_key(key, "at+jwt", "canary-resource-key", claims)
    }

    /// One GET over a fresh connection: status, headers, JSON body.
    pub fn get(&self, path: &str, bearer: Option<&str>) -> (u16, String, Value) {
        self.request("GET", path, bearer, &[], b"")
    }

    /// One POST of a JSON body over a fresh connection.
    pub fn post(&self, path: &str, bearer: Option<&str>, body: &Value) -> (u16, String, Value) {
        self.request(
            "POST",
            path,
            bearer,
            &[("Content-Type", "application/json")],
            body.to_string().as_bytes(),
        )
    }

    /// One request over a fresh connection: status, headers, JSON body (the
    /// body text as a string when it is not JSON). A body adds its
    /// Content-Length.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String, Value) {
        self.request_declaring(method, path, bearer, headers, body.len(), body)
    }

    /// Like [`Self::request`], but the request declares `declared_length`
    /// body bytes and sends only `body`: a server that answers without
    /// waiting for the rest has not buffered the declared body.
    pub fn request_declaring(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        headers: &[(&str, &str)],
        declared_length: usize,
        body: &[u8],
    ) -> (u16, String, Value) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .expect("timeout");
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if let Some(token) = bearer {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        if declared_length > 0 {
            request.push_str(&format!("Content-Length: {declared_length}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).expect("write");
        stream.write_all(body).expect("write the body");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read");
        let text = String::from_utf8(raw).expect("utf8");
        let (head, body) = text.split_once("\r\n\r\n").expect("a header block");
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("a status code");
        let json =
            serde_json::from_str(body.trim()).unwrap_or_else(|_| Value::String(body.to_owned()));
        (status, head.to_owned(), json)
    }
}

pub fn expected_basic() -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{USERNAME}:{PASSWORD}"))
    )
}

pub fn copy_example_project(directory: &std::path::Path) {
    copy_project(
        &Served::example_project(),
        Some(&Served::example_profile()),
        directory,
    );
}

/// The govstack example in a copy a test can edit.
pub fn copy_govstack_project(directory: &std::path::Path) {
    copy_project(&Served::govstack_project(), None, directory);
}

fn copy_project(project: &Path, profile: Option<&Path>, directory: &std::path::Path) {
    fn copy(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).expect("create the copy directory");
        for entry in std::fs::read_dir(from).expect("read the example directory") {
            let entry = entry.expect("a directory entry");
            let target = to.join(entry.file_name());
            if entry.file_type().expect("a file type").is_dir() {
                copy(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), &target).expect("copy a file");
            }
        }
    }
    copy(project, directory);
    // The example folder holds only the project: the copy carries its own
    // pack, scripts and profile beside it, so a test can edit them.
    let packs = Served::example_pack();
    copy(packs.parent().expect("the pack directory"), directory);
    if let Some(profile) = profile {
        std::fs::copy(profile, directory.join("profile.yaml")).expect("copy the profile");
    }
}

/// The digest string the pins use for `bytes`.
pub fn digest_of(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// Replace one pack script in a copied project and re-pin it: the pack
/// pins the script's digest and the project pins the pack's.
pub fn replace_pack_script(directory: &Path, script: &str, text: &str) {
    let script_path = directory.join(script);
    let old = std::fs::read(&script_path).expect("the script is readable");
    let pack_path = directory.join("pack.yaml");
    let pack = std::fs::read_to_string(&pack_path).expect("the pack is readable");
    let old_pin = digest_of(&old);
    assert!(
        pack.contains(&old_pin),
        "the pack pins the committed script"
    );
    let edited = pack.replace(&old_pin, &digest_of(text.as_bytes()));
    let project_path = directory.join("project.yaml");
    let project = std::fs::read_to_string(&project_path).expect("the project is readable");
    let pinned = digest_of(pack.as_bytes());
    assert!(
        project.contains(&pinned),
        "the project pins the committed pack"
    );
    std::fs::write(&script_path, text).expect("write the script");
    std::fs::write(&pack_path, &edited).expect("write the pack");
    std::fs::write(
        &project_path,
        project.replace(&pinned, &digest_of(edited.as_bytes())),
    )
    .expect("write the project");
}

/// Replace `from` with `to` in a copied project's profile and re-pin it:
/// the project pins the profile's digest.
pub fn replace_profile_text(directory: &Path, from: &str, to: &str) {
    let profile_path = directory.join("profile.yaml");
    let profile = std::fs::read_to_string(&profile_path).expect("the profile is readable");
    assert!(profile.contains(from), "the profile carries the text");
    let edited = profile.replacen(from, to, 1);
    let project_path = directory.join("project.yaml");
    let project = std::fs::read_to_string(&project_path).expect("the project is readable");
    let pinned = digest_of(profile.as_bytes());
    assert!(
        project.contains(&pinned),
        "the project pins the committed profile"
    );
    std::fs::write(&profile_path, &edited).expect("write the profile");
    std::fs::write(
        &project_path,
        project.replace(&pinned, &digest_of(edited.as_bytes())),
    )
    .expect("write the project");
}

/// Replace `from` with `to` in a copied project's pack and re-pin it: the
/// project pins the pack's digest.
pub fn replace_pack_text(directory: &Path, from: &str, to: &str) {
    let pack_path = directory.join("pack.yaml");
    let pack = std::fs::read_to_string(&pack_path).expect("the pack is readable");
    assert!(pack.contains(from), "the pack carries the text");
    let edited = pack.replacen(from, to, 1);
    let project_path = directory.join("project.yaml");
    let project = std::fs::read_to_string(&project_path).expect("the project is readable");
    let pinned = digest_of(pack.as_bytes());
    assert!(
        project.contains(&pinned),
        "the project pins the committed pack"
    );
    std::fs::write(&pack_path, &edited).expect("write the pack");
    std::fs::write(
        &project_path,
        project.replace(&pinned, &digest_of(edited.as_bytes())),
    )
    .expect("write the project");
}
