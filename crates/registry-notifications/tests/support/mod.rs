// SPDX-License-Identifier: Apache-2.0

//! The deployment both message suites run against: an isolated schema, a
//! copy of the published starter package applied to it, the runtime's
//! message store and keyed journal, and the public router behind an
//! authenticator that accepts symmetric test tokens.
//!
//! Every suite that includes this module uses a different part of it, so
//! an item one suite leaves unused is not dead code.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::{to_bytes, Body};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use registry_notifications::activation::ApplyRequest;
use registry_notifications::audit::NotificationsAudit;
use registry_notifications::auth::{IssuerSource, NotificationsAuthenticator};
use registry_notifications::config::{AdmittedClients, RuntimeConfig};
use registry_notifications::dispatch::{dispatcher, Transports};
use registry_notifications::http::{metrics_router, router, HttpState, Readiness};
use registry_notifications::limits::{
    CallbackLimits, CallerLimits, CALLBACK_BURST, CALLBACK_REQUESTS_PER_MINUTE,
};
use registry_notifications::messages::{MessageService, MessageStore};
use registry_notifications::metrics::Metrics;
use registry_notifications::package::{load_package, package_inputs, write_package_inputs};
use registry_notifications::providers::{activate_providers, CallbackReceivers};
use registry_notifications::runtime::apply_activation;
use registry_notifications::store::PostgresStore;
use registry_notifications_core::{AccessProfile, AccessProfiles, Package, IDEMPOTENCY_KEY_HEADER};
use registry_platform_audit::{AuditKeyHasher, AuditProfile, AuditWriter};
use registry_platform_oidc::{DeclaredKinds, JwksFetcher, JwksFetcherConfig, TokenVerifierConfig};
use registry_platform_testing::ReservedPort;
use serde_json::{json, Value};
use tower::ServiceExt as _;
use uuid::Uuid;

pub const ISSUER: &str = "https://identity.example.test";
pub const AUDIENCE: &str = "urn:example:notifications";
const TOKEN_SECRET: &[u8] = b"01234567890123456789012345678901";
const AUDIT_SECRET: &str = "an-audit-master-secret-of-32-bytes!";
const ROTATED_AUDIT_SECRET: &str = "a-rotated-audit-master-secret-of-32-bytes";

/// A deterministic direct-audit sink that accepts `accepted_writes` entries
/// and refuses the next one while retaining the accepted envelopes.
#[derive(Clone)]
pub struct RefusingAuditSink {
    writes: Arc<AtomicUsize>,
    accepted_writes: usize,
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl RefusingAuditSink {
    pub fn after(accepted_writes: usize) -> Self {
        Self {
            writes: Arc::default(),
            accepted_writes,
            bytes: Arc::default(),
        }
    }

    pub fn entries(&self) -> Vec<Value> {
        String::from_utf8(self.bytes.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

impl std::io::Write for RefusingAuditSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.writes.fetch_add(1, Ordering::SeqCst) >= self.accepted_writes {
            return Err(std::io::Error::other(
                "the test audit destination refused the write",
            ));
        }
        self.bytes.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The recipient, template data, and principal every test submission
/// carries. None of them may reach a log line or an audit record.
pub const RECIPIENT: &str = "ada.lovelace@example.org";
pub const PHONE: &str = "+15551234567";
pub const NAME: &str = "Ada Lovelace";
pub const OFFICE: &str = "Central Registry Office";
pub const SENDER_PRINCIPAL: &str = "case-system-principal";
pub const OTHER_SENDER_PRINCIPAL: &str = "another-case-principal";
pub const OPERATOR_PRINCIPAL: &str = "operator-1";

/// Everything a log line or an audit record must never carry.
pub fn forbidden_values() -> Vec<String> {
    vec![
        RECIPIENT.to_owned(),
        PHONE.to_owned(),
        NAME.to_owned(),
        OFFICE.to_owned(),
        SENDER_PRINCIPAL.to_owned(),
        OTHER_SENDER_PRINCIPAL.to_owned(),
        OPERATOR_PRINCIPAL.to_owned(),
        String::from_utf8(TOKEN_SECRET.to_vec()).unwrap(),
        AUDIT_SECRET.to_owned(),
        "postgres://".to_owned(),
    ]
}

/// A global subscriber that writes every operational log line, as JSON,
/// into one buffer the suite reads back.
pub fn captured_logs() -> String {
    String::from_utf8(log_buffer().lock().unwrap().clone()).unwrap()
}

fn log_buffer() -> &'static Arc<Mutex<Vec<u8>>> {
    static BUFFER: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    BUFFER.get_or_init(|| Arc::new(Mutex::new(Vec::new())))
}

#[derive(Clone)]
struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for BufferWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn capture_logs() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let buffer = Arc::clone(log_buffer());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || BufferWriter(Arc::clone(&buffer)))
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one global log subscriber");
    });
}

/// One isolated schema and the secret reference that reaches it.
pub struct Isolated {
    pub schema: String,
    reference: String,
    pub admin: tokio_postgres::Client,
}

impl Isolated {
    /// Return once `count` sessions wait for a lock the admin session holds,
    /// directly or behind one that does.
    pub async fn sessions_behind_admin(&self, count: i64) {
        loop {
            let waiting: i64 = self
                .admin
                .query_one(
                    "WITH RECURSIVE waiting(pid) AS ( \
                         SELECT pg_backend_pid() \
                       UNION \
                         SELECT lock.pid FROM pg_locks AS lock, waiting \
                          WHERE NOT lock.granted \
                            AND waiting.pid = ANY(pg_blocking_pids(lock.pid))) \
                     SELECT count(*) - 1 FROM waiting",
                    &[],
                )
                .await
                .expect("count the waiting sessions")
                .get(0);
            if waiting >= count {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}

pub async fn isolated_schema() -> Isolated {
    let base = std::env::var("NOTIFICATIONS_TEST_DATABASE_URL")
        .expect("NOTIFICATIONS_TEST_DATABASE_URL names a disposable PostgreSQL test server");
    let schema = format!("notifications_{}", Uuid::new_v4().simple());
    let separator = if base.contains('?') { '&' } else { '?' };
    let scoped = format!("{base}{separator}options=-csearch_path%3D{schema}");
    let (admin, connection) = tokio_postgres::connect(&scoped, tokio_postgres::NoTls)
        .await
        .expect("connect the notifications test database");
    tokio::spawn(async move {
        connection
            .await
            .expect("the notifications admin connection")
    });
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .expect("an isolated notifications schema");
    let secret_name =
        format!("NOTIFICATIONS_SCHEMA_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&secret_name, &scoped);
    Isolated {
        schema,
        reference: format!("secret:env/{secret_name}"),
        admin,
    }
}

/// A public P-256 key (RFC 7517, appendix A.1); nothing here signs a token
/// with it. The runtime configuration needs a key source; the router the
/// suites call verifies with the symmetric test key instead.
fn static_jwks() -> String {
    json!({"keys": [{
        "kty": "EC",
        "crv": "P-256",
        "kid": "test-1",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"
    }]})
    .to_string()
}

pub fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Caller limits no suite of another behavior reaches: the starter's burst
/// of ten would refuse a suite that submits more. The request rate itself
/// is proven by the HTTP unit tests.
pub fn standard_callback_limits() -> CallbackLimits {
    CallbackLimits::new(CALLBACK_REQUESTS_PER_MINUTE, CALLBACK_BURST).expect("the callback limits")
}

pub fn unmetered_limits(package: &Package) -> CallerLimits {
    let profiles = package
        .access_profiles()
        .iter()
        .cloned()
        .map(|profile| AccessProfile {
            requests_per_minute: 60_000,
            burst: 10_000,
            ..profile
        })
        .collect();
    CallerLimits::new(&AccessProfiles::new(profiles).expect("the profiles")).expect("the limits")
}

/// A migrated schema with the starter package applied, and the runtime
/// pieces the message routes and the worker run on.
pub struct Harness {
    root: tempfile::TempDir,
    /// Keeps the port the runtime configuration names for a served runtime.
    _listener: ReservedPort,
    pub isolated: Isolated,
    pub config: RuntimeConfig,
    pub package: Arc<Package>,
    pub store: PostgresStore,
    pub service: Arc<MessageService>,
    pub audit: Arc<NotificationsAudit>,
    pub metrics: Arc<Metrics>,
    /// The transports of the providers the runtime configuration connects.
    pub transports: Arc<Transports>,
    pub callbacks: Arc<CallbackReceivers>,
    pub app: Router,
}

impl Harness {
    pub async fn start() -> Self {
        Self::start_with(Value::Null, |_| {}).await
    }

    /// Start with `providers` as the runtime configuration's providers
    /// block, activated as the runtime activates them, after
    /// `adjust_package` has changed the package copy.
    pub async fn start_with(providers: Value, adjust_package: impl FnOnce(&Path)) -> Self {
        capture_logs();
        let isolated = isolated_schema().await;
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .expect("a runtime directory");
        let starter = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/notifications/examples/starter");
        let project_root = root.path().join("project");
        std::fs::create_dir_all(&project_root).unwrap();
        std::fs::copy(
            starter.join("notifications.yaml"),
            project_root.join("notifications.yaml"),
        )
        .unwrap();
        copy_tree(&starter.join("templates"), &project_root.join("templates"));
        copy_tree(&starter.join("providers"), &project_root.join("providers"));
        adjust_package(&project_root);
        let package_root = root.path().join("package");
        let inputs = package_inputs(&project_root).expect("the starter package inputs");
        write_package_inputs(&package_root, &inputs, None).expect("the installed starter package");
        let listener = ReservedPort::new();
        let runtime_path = write_runtime(
            root.path(),
            &package_root,
            listener.address(),
            &isolated.reference,
            providers,
        );
        let config = RuntimeConfig::load(
            &runtime_path,
            registry_notifications::config::DEFAULT_POSTURE,
        )
        .expect("the runtime configuration");
        apply_activation(&config, &ApplyRequest::default())
            .await
            .expect("apply the starter");

        let package = Arc::new(load_package(&package_root).expect("the starter").package);
        let secrets = config.secret_resolver().expect("the secret resolver");
        let store = PostgresStore::connect_runtime(
            &config.database.as_database_config(),
            &secrets,
            config.development_witness(),
            config.database.pool.as_ref(),
        )
        .expect("the store");
        let audit = Arc::new(NotificationsAudit::new(
            AuditWriter::open(
                config.audit.destination().expect("audit destination"),
                registry_platform_config::Posture::Production,
            )
            .await
            .expect("the audit writer"),
            test_audit_keys(),
        ));
        let loaded = config.load_package().expect("the package");
        let mut transports = Transports::new();
        let callbacks = Arc::new(
            activate_providers(&config, &loaded, &secrets, &mut transports)
                .expect("activate the configured providers"),
        );
        let transports = Arc::new(transports);
        let schema = store.current_schema().await.expect("the schema");
        let messages = MessageStore::new(
            store.clone(),
            dispatcher(
                store.clone(),
                &schema,
                Arc::clone(&transports),
                Arc::clone(&audit),
            )
            .expect("the dispatcher"),
            Arc::clone(&audit),
        );
        let service = Arc::new(MessageService::new(
            messages,
            Arc::clone(&audit),
            config.retention,
            loaded.receipt_providers(),
        ));
        let metrics = Arc::new(Metrics::default());
        let admitted = config
            .admitted_clients(package.access_profiles())
            .expect("the clients the runtime file admits");
        let authenticator = Arc::new(authenticator(
            &admitted["main"],
            package.access_profiles().clone(),
        ));
        let app = router(HttpState {
            posture: registry_platform_config::PostureReport::new(
                registry_notifications::config::DEFAULT_POSTURE,
            ),
            authenticator,
            readiness: Readiness::Store {
                store: store.clone(),
                database_id: config.database_id().to_owned(),
                package_digest: package.digest().to_owned(),
                audit: Arc::clone(&audit),
            },
            metrics: Arc::clone(&metrics),
            limits: Arc::new(unmetered_limits(&package)),
            package: Arc::clone(&package),
            audit: Arc::clone(&audit),
            messages: Some(Arc::clone(&service)),
            callbacks: Arc::clone(&callbacks),
            callback_limits: Arc::new(standard_callback_limits()),
        });
        Self {
            root,
            _listener: listener,
            isolated,
            config,
            package,
            store,
            service,
            audit,
            metrics,
            transports,
            callbacks,
            app,
        }
    }

    pub fn runtime_path(&self) -> PathBuf {
        self.root.path().join("runtime.yaml")
    }

    /// The clients the runtime file admits, derived from the package.
    fn admitted(&self) -> AdmittedClients {
        self.config
            .admitted_clients(self.package.access_profiles())
            .expect("the clients the runtime file admits")
            .remove("main")
            .expect("the main issuer entry")
    }

    pub async fn publish(&self) {}

    /// Every record the journal holds, across its segments, oldest first
    /// within each segment.
    pub fn journal(&self) -> Vec<Value> {
        let path = self.config.audit.path.as_ref().expect("an audit file path");
        let directory = path.parent().expect("an audit directory");
        let mut files: Vec<PathBuf> = std::fs::read_dir(directory)
            .expect("the audit directory")
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        files
            .iter()
            .flat_map(|file| {
                std::fs::read_to_string(file)
                    .unwrap()
                    .lines()
                    .filter(|line| !line.is_empty())
                    .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                    .filter(|entry| entry.get("record").is_some())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    pub fn verify_journal(&self) -> usize {
        self.journal().len()
    }

    /// The response records accepted by the direct audit writer.
    pub async fn audit_responses(&self) -> Vec<Value> {
        self.journal()
            .into_iter()
            .filter(|entry| entry["phase"] == "response")
            .map(|entry| entry["record"].clone())
            .collect()
    }

    /// Run one statement against the isolated schema as the test's admin.
    pub async fn execute(
        &self,
        statement: &str,
        parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> u64 {
        self.isolated
            .admin
            .execute(statement, parameters)
            .await
            .unwrap()
    }

    pub async fn count(&self, query: &str) -> i64 {
        self.isolated
            .admin
            .query_one(query, &[])
            .await
            .unwrap()
            .get(0)
    }

    /// The dispatch state of one message.
    pub async fn state(&self, message_id: Uuid) -> String {
        self.isolated
            .admin
            .query_one(
                "SELECT state FROM messaging_dispatch_jobs WHERE message_id = $1",
                &[&message_id],
            )
            .await
            .unwrap()
            .get(0)
    }

    pub async fn submit(&self, bearer: &str, key: &str, body: &Value) -> (StatusCode, Value) {
        let (status, _, answer) = submit_to(self.app.clone(), bearer, key, body).await;
        (status, answer)
    }

    /// A router over the same schema, package, and journal with a message
    /// service and limits built again, as a restarted runtime builds them:
    /// nothing held in memory by the first survives into it.
    pub async fn restarted_app(&self) -> Router {
        self.app_with_access_profiles(self.package.access_profiles().clone())
            .await
    }

    /// A restarted router whose callers resolve to `profiles` instead of the
    /// package's own access profiles, as after an activation that changed
    /// what a caller may send.
    pub async fn app_with_access_profiles(&self, profiles: AccessProfiles) -> Router {
        self.app_with_profiles_and_limits(profiles, unmetered_limits(&self.package))
            .await
    }

    /// Rebuild the router with a bounded submission budget for rate tests.
    pub async fn app_with_caller_limits(&self, limits: CallerLimits) -> Router {
        self.app_with_profiles_and_limits(self.package.access_profiles().clone(), limits)
            .await
    }

    async fn app_with_profiles_and_limits(
        &self,
        profiles: AccessProfiles,
        limits: CallerLimits,
    ) -> Router {
        let schema = self.store.current_schema().await.expect("the schema");
        let messages = MessageStore::new(
            self.store.clone(),
            dispatcher(
                self.store.clone(),
                &schema,
                Arc::clone(&self.transports),
                Arc::clone(&self.audit),
            )
            .expect("the dispatcher"),
            Arc::clone(&self.audit),
        );
        let loaded = self.config.load_package().expect("the package");
        let service = Arc::new(MessageService::new(
            messages,
            Arc::clone(&self.audit),
            self.config.retention,
            loaded.receipt_providers(),
        ));
        router(HttpState {
            posture: registry_platform_config::PostureReport::new(
                registry_notifications::config::DEFAULT_POSTURE,
            ),
            authenticator: Arc::new(authenticator(&self.admitted(), profiles)),
            readiness: Readiness::Store {
                store: self.store.clone(),
                database_id: self.config.database_id().to_owned(),
                package_digest: self.package.digest().to_owned(),
                audit: Arc::clone(&self.audit),
            },
            metrics: Arc::new(Metrics::default()),
            limits: Arc::new(limits),
            package: Arc::clone(&self.package),
            audit: Arc::clone(&self.audit),
            messages: Some(service),
            callbacks: Arc::clone(&self.callbacks),
            callback_limits: Arc::new(standard_callback_limits()),
        })
    }

    /// Rebuild the submission edge over this isolated schema with a supplied
    /// audit writer. Tests use this to place a deterministic writer failure
    /// between the committed message and its HTTP response.
    pub async fn app_with_audit(&self, audit: Arc<NotificationsAudit>) -> Router {
        let schema = self.store.current_schema().await.expect("the schema");
        let dispatcher = dispatcher(
            self.store.clone(),
            &schema,
            Arc::clone(&self.transports),
            Arc::clone(&audit),
        )
        .expect("the dispatcher");
        let loaded = self.config.load_package().expect("the package");
        let service = Arc::new(MessageService::new(
            MessageStore::new(self.store.clone(), dispatcher, Arc::clone(&audit)),
            Arc::clone(&audit),
            self.config.retention,
            loaded.receipt_providers(),
        ));
        router(HttpState {
            posture: registry_platform_config::PostureReport::new(
                registry_notifications::config::DEFAULT_POSTURE,
            ),
            authenticator: Arc::new(authenticator(
                &self.admitted(),
                self.package.access_profiles().clone(),
            )),
            readiness: Readiness::Store {
                store: self.store.clone(),
                database_id: self.config.database_id().to_owned(),
                package_digest: self.package.digest().to_owned(),
                audit: Arc::clone(&audit),
            },
            metrics: Arc::new(Metrics::default()),
            limits: Arc::new(unmetered_limits(&self.package)),
            package: Arc::clone(&self.package),
            audit,
            messages: Some(service),
            callbacks: Arc::clone(&self.callbacks),
            callback_limits: Arc::new(standard_callback_limits()),
        })
    }

    /// Submit `body` as the starter's sender and return the accepted id.
    pub async fn accepted(&self, body: &Value) -> Uuid {
        let (status, receipt) = self
            .submit(&sender_token(), &Uuid::new_v4().to_string(), body)
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
        Uuid::parse_str(receipt["id"].as_str().unwrap()).unwrap()
    }

    /// Send one request through the public router.
    pub async fn send(&self, request: Request<Body>) -> (StatusCode, Value) {
        send(self.app.clone(), request).await
    }

    pub async fn call(&self, method: &str, uri: &str, bearer: Option<&str>) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(bearer) = bearer {
            request = request.header(AUTHORIZATION, format!("Bearer {bearer}"));
        }
        send(self.app.clone(), request.body(Body::empty()).unwrap()).await
    }

    /// Scrape the metrics listener the runtime serves beside this app: its
    /// counters and the dispatch queue sampled from this schema.
    pub async fn scrape(&self) -> String {
        let request = Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap();
        let response = metrics_router(
            Arc::clone(&self.metrics),
            Some(self.store.clone()),
            registry_platform_config::Posture::Production,
        )
        .oneshot(request)
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// The value of one scraped series, named with its labels, or `None`
    /// when the scrape has no sample for it.
    pub async fn sample(&self, series: &str) -> Option<i64> {
        let text = self.scrape().await;
        let prefix = format!("{series} ");
        text.lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .map(|value| value.parse().unwrap())
    }
}

pub fn test_audit_keys() -> AuditKeyHasher {
    AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        AUDIT_SECRET.as_bytes().to_vec(),
    ))
    .expect("the audit profile")
    .key_hasher()
}

pub fn test_audit(writer: AuditWriter) -> Arc<NotificationsAudit> {
    Arc::new(NotificationsAudit::new(writer, test_audit_keys()))
}

/// A journal under a different audit reference key, as a runtime restarted
/// after an `audit.hashKeyRef` rotation builds it: every principal and
/// recipient pseudonym it computes differs from the ones `test_audit` does.
pub fn rotated_test_audit(writer: AuditWriter) -> Arc<NotificationsAudit> {
    let profile = AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        ROTATED_AUDIT_SECRET.as_bytes().to_vec(),
    ))
    .expect("the rotated audit profile");
    Arc::new(NotificationsAudit::new(writer, profile.key_hasher()))
}

/// Submit `body` under `key` through `app`, answering the status, the
/// headers, and the body.
pub async fn submit_to(
    app: Router,
    bearer: &str,
    key: &str,
    body: &Value,
) -> (StatusCode, HeaderMap, Value) {
    let request = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .header(IDEMPOTENCY_KEY_HEADER, key)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, body)
}

async fn send(app: Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, body)
}

pub async fn send_app(app: Router, request: Request<Body>) -> (StatusCode, Value) {
    send(app, request).await
}

fn write_runtime(
    root: &Path,
    package: &Path,
    listener: SocketAddr,
    database: &str,
    providers: Value,
) -> PathBuf {
    let jwks_name = format!("NOTIFICATIONS_JWKS_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    let audit_name =
        format!("NOTIFICATIONS_AUDIT_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&jwks_name, static_jwks());
    std::env::set_var(&audit_name, AUDIT_SECRET);
    let runtime = json!({
        "apiVersion": registry_notifications_core::NOTIFICATIONS_RUNTIME_API_VERSION,
        "kind": registry_notifications_core::NOTIFICATIONS_RUNTIME_KIND,
        "identity": {"databaseId": "notifications-test"},
        "package": {"root": package},
        "listener": {"bind": listener.to_string(), "tlsTermination": "development-loopback"},
        "secretProviders": {"environment": {}},
        "database": {
            "runtimeUrlRef": database,
            "migrationUrlRef": database,
            "transport": "loopback-plaintext"
        },
        "authentication": {"oidc": {"issuers": {"main": {
            "issuer": ISSUER,
            "audience": AUDIENCE,
            "jwksSource": {"type": "static", "documentRef": format!("secret:env/{jwks_name}")},
            "allowedClients": "from-package"
        }}}},
        "audit": {
            "path": root.join("audit").join("notifications.jsonl"),
            "retentionDays": 90,
            "hashKeyRef": format!("secret:env/{audit_name}")
        }
    });
    let mut runtime = runtime;
    if !providers.is_null() {
        runtime["providers"] = providers;
    }
    let path = root.join("runtime.yaml");
    std::fs::write(&path, serde_norway::to_string(&runtime).unwrap()).unwrap();
    path
}

/// The runtime's verifier profile, with the symmetric test algorithm in
/// place of the production asymmetric pair.
fn verifier(admitted: &AdmittedClients) -> TokenVerifierConfig {
    TokenVerifierConfig::access_token_profile(
        ISSUER,
        vec![AUDIENCE.to_owned()],
        vec![Algorithm::HS256],
        registry_platform_oidc::access_token_typ_set("at+jwt"),
    )
    .with_scope_claim("registry_scopes")
    .with_allowed_clients(admitted.as_slice().to_vec())
}

/// The authenticator over the runtime's one issuer entry.
fn authenticator(
    admitted: &AdmittedClients,
    profiles: AccessProfiles,
) -> NotificationsAuthenticator {
    NotificationsAuthenticator::new(
        vec![IssuerSource::new(
            "main",
            verifier(admitted),
            keys(),
            DeclaredKinds::None,
        )],
        profiles,
    )
    .expect("one issuer entry")
}

fn keys() -> Arc<JwksFetcher> {
    Arc::new(JwksFetcher::new_static(
        serde_json::from_value(json!({"keys": [{
            "kty": "oct",
            "kid": "test",
            "alg": "HS256",
            "use": "sig",
            "k": URL_SAFE_NO_PAD.encode(TOKEN_SECRET),
        }]}))
        .unwrap(),
        JwksFetcherConfig::defaults(),
    ))
}

/// Sign an access token, filling in the claims a real token always carries.
pub fn token(mut claims: Value) -> String {
    let now = chrono::Utc::now().timestamp();
    let object = claims.as_object_mut().unwrap();
    object.entry("iss").or_insert(json!(ISSUER));
    object.entry("aud").or_insert(json!(AUDIENCE));
    object.entry("iat").or_insert(json!(now));
    object.entry("exp").or_insert(json!(now + 300));
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test".to_owned());
    header.typ = Some("at+jwt".to_owned());
    jsonwebtoken::encode(&header, &claims, &EncodingKey::from_secret(TOKEN_SECRET)).unwrap()
}

pub fn sender_claims(principal: &str) -> Value {
    json!({
        "sub": principal,
        "azp": "case-system",
        "registry_scopes": "notifications:send",
        "registry_actor_kind": "service",
    })
}

pub fn sender_token_for(principal: &str) -> String {
    token(sender_claims(principal))
}

pub fn sender_token() -> String {
    sender_token_for(SENDER_PRINCIPAL)
}

pub fn operator_token() -> String {
    token(json!({
        "sub": OPERATOR_PRINCIPAL,
        "azp": "operations-console",
        "registry_scopes": "notifications:operate",
        "registry_actor_kind": "human",
    }))
}

/// An email submission through the starter's transactional profile.
pub fn email_submission() -> Value {
    json!({
        "senderProfile": "transactional",
        "to": {"email": RECIPIENT},
        "template": {"id": "appointment-reminder", "version": "1"},
        "locale": "en",
        "data": {"name": NAME, "day": "2026-10-01", "office": OFFICE},
        "correlationId": "case-42"
    })
}

/// An SMS submission through the starter's reminders-sms profile.
pub fn sms_submission() -> Value {
    json!({
        "senderProfile": "reminders-sms",
        "to": {"phone": PHONE},
        "template": {"id": "appointment-reminder-sms", "version": "1"},
        "locale": "en",
        "data": {"name": NAME, "day": "2026-10-01", "office": OFFICE}
    })
}

/// Fail naming the first forbidden value `value` carries.
pub fn assert_absent(what: &str, value: &Value) {
    if let Err(leak) =
        registry_platform_testing::assert_json_absent_strings(value, forbidden_values())
    {
        panic!("{what} carries a forbidden value: {leak:?}");
    }
}

/// Fail when any captured log line carries a forbidden value.
pub fn assert_logs_clean() {
    let logs = captured_logs();
    let mut buffer = Vec::new();
    for line in logs.lines().filter(|line| !line.is_empty()) {
        buffer.push(serde_json::from_str::<Value>(line).expect("a JSON log line"));
    }
    assert_absent("the operational log", &Value::Array(buffer));
}
