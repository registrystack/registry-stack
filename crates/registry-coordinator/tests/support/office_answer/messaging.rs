// SPDX-License-Identifier: Apache-2.0
//! Real local Messaging service harness (`messaging` + `messagingctl`) backed
//! by an isolated PostgreSQL schema and fronted by a loopback witness proxy
//! that records every `POST /v1/messages` submission and upstream status.
//!
//! Configures an SMTP provider with no external delivery; only authoritative
//! Messaging acceptance and receipts are observed.

use std::{
    ffi::OsStr,
    fs::OpenOptions,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{
        header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING},
        HeaderMap, Method, Uri,
    },
    response::Response,
    Router,
};
use registry_platform_testing::ReservedPort;
use serde_json::json;
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::{
    private_file, require_env, EphemeralRoot, LocalDistrictIssuer, CASEWORK_PRODUCER_CLIENT,
    MESSAGING_AUDIENCE,
};

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct RecordedMessageCall {
    pub status: u16,
    pub body: Vec<u8>,
}

struct WitnessState {
    upstream_origin: String,
    client: reqwest::Client,
    submissions: Mutex<Vec<RecordedMessageCall>>,
}

struct ServiceProcess(Child);

impl Drop for ServiceProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct OwnedMessagingSchema {
    database: String,
    schema: String,
}

impl Drop for OwnedMessagingSchema {
    fn drop(&mut self) {
        let database = self.database.clone();
        let schema = self.schema.clone();
        let schema_name = schema.clone();
        let result = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build Messaging schema cleanup runtime")
                .block_on(async move {
                    let (admin, connection) =
                        tokio_postgres::connect(&database, tokio_postgres::NoTls).await?;
                    let task = tokio::spawn(connection);
                    admin
                        .batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE"))
                        .await?;
                    task.abort();
                    Ok::<(), tokio_postgres::Error>(())
                })
        })
        .join();
        if !matches!(result, Ok(Ok(()))) {
            eprintln!("office_answer Messaging schema cleanup failed for {schema_name}");
        }
    }
}

/// Independently built `messaging` service backed by an isolated PostgreSQL
/// schema and reached over loopback HTTP through a recording witness proxy.
#[allow(dead_code)]
pub struct NativeMessaging {
    pub origin: String,
    witness: Arc<WitnessState>,
    witness_server: JoinHandle<()>,
    database: String,
    schema: String,
    // Drop order: stop child process before dropping isolated schema and root.
    _process: ServiceProcess,
    _port: ReservedPort,
    _owned_schema: OwnedMessagingSchema,
    _root: EphemeralRoot,
}

#[allow(dead_code)]
impl NativeMessaging {
    pub async fn start(issuer: &LocalDistrictIssuer) -> Self {
        let ctl_binary = require_binary("COORDINATOR_MESSAGINGCTL_BIN");
        let service_binary = require_binary("COORDINATOR_MESSAGING_BIN");
        let database = require_env("COORDINATOR_MESSAGING_TEST_DATABASE_URL");
        let coordinator_db = require_env("COORDINATOR_TEST_DATABASE_URL");
        let casework_db = require_env("COORDINATOR_CASEWORK_TEST_DATABASE_URL");
        assert_ne!(
            database, coordinator_db,
            "COORDINATOR_MESSAGING_TEST_DATABASE_URL must be distinct from COORDINATOR_TEST_DATABASE_URL"
        );
        assert_ne!(
            database, casework_db,
            "COORDINATOR_MESSAGING_TEST_DATABASE_URL must be distinct from COORDINATOR_CASEWORK_TEST_DATABASE_URL"
        );

        let root = EphemeralRoot::new("office-answer-messaging-");
        let project = root.path().join("project");
        let template = project.join("templates/check-current-reviews/1");
        std::fs::create_dir_all(template.join("en")).expect("create Messaging template directory");
        std::fs::write(
            project.join("messaging.yaml"),
            serde_norway::to_string(&json!({
                "apiVersion": "id.registrystack.org/formats/messaging/project/v1alpha1",
                "kind": "MessagingProject",
                "project": { "id": "office-decision-notices", "version": "1" },
                "providers": { "mail-relay": { "type": "smtp" } },
                "senderProfiles": {
                    "transactional": {
                        "channel": "email",
                        "provider": "mail-relay",
                        "sender": "notices@example.invalid"
                    }
                },
                "templates": [{ "id": "check-current-reviews", "version": "1" }],
                "accessProfiles": {
                    "office-notices": {
                        "principalClaim": "sub",
                        "requiredScopes": ["messaging:send"],
                        "requesterClients": [CASEWORK_PRODUCER_CLIENT],
                        "actorKind": "service",
                        "actsAs": "sender",
                        "senderProfiles": ["transactional"],
                        "templates": ["check-current-reviews"],
                        "requestsPerMinute": 600,
                        "burst": 100
                    }
                }
            }))
            .expect("serialize messaging.yaml"),
        )
        .expect("write messaging.yaml");
        std::fs::write(
            template.join("template.yaml"),
            "apiVersion: id.registrystack.org/formats/messaging/template/v1alpha1\nkind: MessagingTemplate\nchannel: email\nlocales: [en]\nparts: [subject, text]\n",
        )
        .expect("write template.yaml");
        // Strictly reject any case data in the reminder payload.
        std::fs::write(
            template.join("schema.json"),
            json!({
                "type": "object",
                "additionalProperties": false
            })
            .to_string(),
        )
        .expect("write template schema.json");
        std::fs::write(template.join("sample.json"), "{}").expect("write template sample.json");
        std::fs::write(template.join("en/subject.j2"), "Pending permit decisions")
            .expect("write subject.j2");
        std::fs::write(
            template.join("en/text.j2"),
            "Check current pending permit decisions.",
        )
        .expect("write text.j2");

        let package = root.path().join("package");
        run_messagingctl(
            &ctl_binary,
            &[
                OsStr::new("package"),
                project.as_os_str(),
                OsStr::new("--output"),
                package.as_os_str(),
            ],
            &root.path().join("package.log"),
        );

        let schema = format!("office_answer_msg_{}", Uuid::new_v4().simple());
        let (admin, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
            .await
            .expect("connect Messaging test database");
        let admin_task = tokio::spawn(connection);
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .expect("create isolated Messaging schema");
        admin_task.abort();
        let owned_schema = OwnedMessagingSchema {
            database: database.clone(),
            schema: schema.clone(),
        };

        let separator = if database.contains('?') { '&' } else { '?' };
        let scoped_database = format!("{database}{separator}options=-csearch_path%3D{schema}");
        let jwks = issuer.jwks_bytes();
        for (name, bytes) in [
            ("database", scoped_database.as_bytes()),
            ("jwks", jwks.as_slice()),
            (
                "audit-key",
                b"synthetic-messaging-audit-key-0123456789".as_slice(),
            ),
        ] {
            private_file(&root.path().join(name), bytes);
        }

        let reserved_port = ReservedPort::new();
        let address = reserved_port.address();
        let upstream_origin = format!("http://{address}");
        let runtime_config_path = root.path().join("messaging-runtime.yaml");
        private_file(
            &runtime_config_path,
            serde_norway::to_string(&json!({
                "apiVersion": "id.registrystack.org/formats/messaging/runtime/v1alpha1",
                "kind": "MessagingRuntimeConfig",
                "identity": { "databaseId": format!("office-answer-{schema}") },
                "package": { "root": package },
                "listener": {
                    "bind": address.to_string(),
                    "tlsTermination": "development-loopback"
                },
                "secretProviders": { "file": { "root": root.path() } },
                "database": {
                    "runtimeUrlRef": "secret:file/database",
                    "migrationUrlRef": "secret:file/database",
                    "transport": "loopback-plaintext"
                },
                "authentication": {
                    "oidc": {
                        "issuers": {
                            "main": {
                                "issuer": issuer.issuer(),
                                "audience": MESSAGING_AUDIENCE,
                                "jwksSource": {
                                    "type": "static",
                                    "documentRef": "secret:file/jwks"
                                },
                                "scopeClaim": "scope",
                                "allowedClients": [CASEWORK_PRODUCER_CLIENT]
                            }
                        }
                    }
                },
                "audit": {
                    "destination": "file",
                    "path": root.path().join("audit/messaging.ndjson"),
                    "hashKeyRef": "secret:file/audit-key",
                    "retentionDays": 90
                }
            }))
            .expect("serialize messaging-runtime.yaml")
            .as_bytes(),
        );

        run_messagingctl(
            &ctl_binary,
            &[
                OsStr::new("apply"),
                OsStr::new("--runtime-config"),
                runtime_config_path.as_os_str(),
            ],
            &root.path().join("apply.log"),
        );

        let service_log_path = root.path().join("service.log");
        private_file(&service_log_path, b"");
        let service_log = OpenOptions::new()
            .append(true)
            .open(&service_log_path)
            .expect("open Messaging service log");
        let mut process = ServiceProcess(
            Command::new(&service_binary)
                .arg("--runtime-config")
                .arg(&runtime_config_path)
                .arg("serve")
                .stdout(Stdio::from(
                    service_log
                        .try_clone()
                        .expect("clone Messaging service log fd"),
                ))
                .stderr(Stdio::from(service_log))
                .spawn()
                .expect("spawn native Messaging service"),
        );

        let http = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .build()
            .expect("build loopback Messaging client");
        let ready_url = format!("{upstream_origin}/ready");
        let ready_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = process
                .0
                .try_wait()
                .expect("poll Messaging process during readiness wait")
            {
                panic!(
                    "native Messaging exited early with status {status}; inspect {}",
                    service_log_path.display()
                );
            }
            if http
                .get(&ready_url)
                .timeout(Duration::from_secs(3))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                break;
            }
            assert!(
                Instant::now() < ready_deadline,
                "native Messaging was not ready at {ready_url} within 30s; inspect {}",
                service_log_path.display()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let witness = Arc::new(WitnessState {
            upstream_origin,
            client: http,
            submissions: Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .fallback(proxy_messaging_request)
            .with_state(Arc::clone(&witness));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback Messaging witness listener");
        let witness_addr = listener.local_addr().expect("read witness addr");
        let witness_server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve Messaging witness proxy");
        });

        Self {
            origin: format!("http://{witness_addr}"),
            witness,
            witness_server,
            database,
            schema,
            _process: process,
            _port: reserved_port,
            _owned_schema: owned_schema,
            _root: root,
        }
    }

    pub async fn accepted_message_count(&self) -> i64 {
        let (admin, connection) = tokio_postgres::connect(&self.database, tokio_postgres::NoTls)
            .await
            .expect("connect Messaging admin database");
        let task = tokio::spawn(connection);
        let count: i64 = admin
            .query_one(
                &format!("SELECT count(*) FROM {}.messaging_messages", self.schema),
                &[],
            )
            .await
            .expect("count Messaging accepted messages")
            .get(0);
        task.abort();
        count
    }

    pub fn recorded_submissions(&self) -> Vec<RecordedMessageCall> {
        self.witness
            .submissions
            .lock()
            .expect("lock Messaging witness submissions")
            .clone()
    }
}

impl Drop for NativeMessaging {
    fn drop(&mut self) {
        self.witness_server.abort();
    }
}

async fn proxy_messaging_request(
    State(state): State<Arc<WitnessState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or(uri.path());
    let upstream_url = format!("{}{}", state.upstream_origin, path_and_query);
    let mut builder = state.client.request(method.clone(), &upstream_url);
    for (name, value) in &headers {
        if matches!(
            *name,
            HOST | CONTENT_LENGTH | TRANSFER_ENCODING | CONNECTION
        ) {
            continue;
        }
        builder = builder.header(name, value);
    }
    let upstream = builder
        .body(body.to_vec())
        .send()
        .await
        .expect("forward request to native Messaging");
    let status = upstream.status();
    let resp_headers = upstream.headers().clone();
    let resp_bytes = upstream
        .bytes()
        .await
        .expect("read native Messaging response body");

    if method == Method::POST && uri.path() == "/v1/messages" {
        state
            .submissions
            .lock()
            .expect("lock Messaging witness submissions")
            .push(RecordedMessageCall {
                status: status.as_u16(),
                body: body.to_vec(),
            });
    }

    let mut response = Response::builder().status(status);
    for (name, value) in &resp_headers {
        if matches!(*name, CONTENT_LENGTH | TRANSFER_ENCODING | CONNECTION) {
            continue;
        }
        response = response.header(name, value);
    }
    response
        .body(Body::from(resp_bytes))
        .expect("build Messaging witness response")
}

fn require_binary(variable: &str) -> PathBuf {
    let raw = std::env::var_os(variable).unwrap_or_else(|| {
        panic!("{variable} is required to run the live Messaging reminder proof")
    });
    let path = PathBuf::from(raw);
    assert!(
        path.is_file(),
        "{variable} must name an existing executable file: {}",
        path.display()
    );
    path
}

fn run_messagingctl(binary: &Path, args: &[&OsStr], log_path: &Path) {
    let output = Command::new(binary)
        .args(args)
        .output()
        .expect("execute messagingctl");
    let mut combined = output.stdout;
    combined.extend_from_slice(&output.stderr);
    private_file(log_path, &combined);
    assert!(
        output.status.success(),
        "messagingctl failed (status={}); inspect {}",
        output.status,
        log_path.display()
    );
}
