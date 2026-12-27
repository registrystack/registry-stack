// SPDX-License-Identifier: Apache-2.0
//! Real local Coordinator executable harness (`coordinatorctl` + `coordinator`)
//! backed by an isolated PostgreSQL schema and non-superuser role.

use std::{
    ffi::OsStr,
    fs::OpenOptions,
    path::{Path, PathBuf},
    process::{Child, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use chrono::Utc;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_crypto::delivery_signature::{sign, DeliveryKey, DeliveryKeys};
use registry_platform_hooks::{EnvelopeLimits, HookEnvelope};
use registry_platform_testing::{fixtures, ReservedPort};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokio_postgres::NoTls;
use url::Url;
use uuid::Uuid;

use super::{
    private_file, require_env, EphemeralRoot, LocalDistrictIssuer, COORDINATOR_AUDIENCE,
    COORDINATOR_OPERATOR_CLIENT, COORDINATOR_OPERATOR_SUBJECT, COORDINATOR_RECOVERY_CLIENT,
    COORDINATOR_RECOVERY_SUBJECT, EVENT_SIGNING_KEY, EVENT_SOURCE_ID,
};

#[derive(Clone, Debug)]
pub struct CoordinatorSpec {
    pub workflow_id: String,
    pub event_source_key: String,
    /// Producer URI in the event envelope.
    pub event_source: String,
    pub trigger_id: String,
    pub event_type: String,
    pub data_schema: String,
    pub project_dir: PathBuf,
    pub connections: Value,
}

struct CoordinatorProcess(Option<Child>);

impl CoordinatorProcess {
    fn spawn(runtime_config: &Path, log_path: &Path) -> Self {
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .expect("open Coordinator service log");
        let child = super::coordinator_command()
            .arg("--runtime-config")
            .arg(runtime_config)
            .stdout(Stdio::from(
                log.try_clone().expect("clone Coordinator service log fd"),
            ))
            .stderr(Stdio::from(log))
            .spawn()
            .expect("spawn native coordinator process");
        Self(Some(child))
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.0
            .as_mut()
            .expect("Coordinator child handle present")
            .try_wait()
            .expect("poll Coordinator process")
    }

    fn kill_and_wait(mut self) -> std::process::ExitStatus {
        let mut child = self.0.take().expect("Coordinator child handle present");
        child.kill().expect("kill Coordinator process");
        child.wait().expect("wait for killed Coordinator process")
    }
}

impl Drop for CoordinatorProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct OwnedCoordinator {
    database: String,
    namespace: String,
    role: String,
}

impl Drop for OwnedCoordinator {
    fn drop(&mut self) {
        let database = self.database.clone();
        let namespace = self.namespace.clone();
        let role = self.role.clone();
        let result = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build Coordinator cleanup runtime")
                .block_on(async move {
                    let (admin, connection) = tokio_postgres::connect(&database, NoTls).await?;
                    let task = tokio::spawn(connection);
                    admin
                        .batch_execute(&format!(
                            "DROP SCHEMA IF EXISTS {namespace} CASCADE; DROP ROLE IF EXISTS {role}"
                        ))
                        .await?;
                    task.abort();
                    Ok::<(), tokio_postgres::Error>(())
                })
        })
        .join();
        if !matches!(result, Ok(Ok(()))) {
            eprintln!("office_answer Coordinator schema/role cleanup failed");
        }
    }
}

pub struct NativeCoordinator {
    pub origin: String,
    pub workflow_id: String,
    pub package_digest: String,
    trigger_id: String,
    event_type: String,
    data_schema: String,
    runtime_config_path: PathBuf,
    service_log_path: PathBuf,
    operator_token: String,
    recovery_token: String,
    client: reqwest::Client,
    // Drop order: terminate process before dropping schema/role, then clean temp root.
    process: Option<CoordinatorProcess>,
    // Reserved until the process has stopped for good, restarts included.
    _port: ReservedPort,
    owned: OwnedCoordinator,
    root: EphemeralRoot,
}

impl NativeCoordinator {
    pub async fn start(issuer: &LocalDistrictIssuer, spec: CoordinatorSpec) -> Self {
        Self::start_inner(issuer, spec, None).await
    }

    #[allow(dead_code)]
    pub async fn start_packaged(
        issuer: &LocalDistrictIssuer,
        spec: CoordinatorSpec,
        package_dir: PathBuf,
        package_digest: String,
    ) -> Self {
        Self::start_inner(issuer, spec, Some((package_dir, package_digest))).await
    }

    async fn start_inner(
        issuer: &LocalDistrictIssuer,
        spec: CoordinatorSpec,
        prepackaged: Option<(PathBuf, String)>,
    ) -> Self {
        let root = EphemeralRoot::new("office-answer-coordinator-");
        let (package_dir, package_digest) = match prepackaged {
            Some((dir, digest)) => {
                assert!(dir.is_dir(), "prepackaged Coordinator directory must exist");
                assert!(
                    digest.starts_with("sha256:"),
                    "prepackaged Coordinator digest must be a sha256 URI"
                );
                (dir, digest)
            }
            None => {
                let package_dir = root.path().join("package");
                let packaged = run_coordinatorctl(
                    &[
                        OsStr::new("package"),
                        spec.project_dir.as_os_str(),
                        OsStr::new("--output"),
                        package_dir.as_os_str(),
                    ],
                    &root.path().join("package.log"),
                );
                let package_digest = packaged["packageDigest"]
                    .as_str()
                    .expect("coordinatorctl package JSON output carries packageDigest")
                    .to_owned();
                (package_dir, package_digest)
            }
        };

        let database = require_env("COORDINATOR_TEST_DATABASE_URL");
        let (admin, connection) = tokio_postgres::connect(&database, NoTls)
            .await
            .expect("connect to COORDINATOR_TEST_DATABASE_URL");
        let admin_task = tokio::spawn(connection);
        let suffix = Uuid::new_v4().simple().to_string();
        let role = format!("coord_oa_{}", &suffix[..16]);
        let namespace = format!("coordinator_oa_{}", &suffix[..24]);
        let password = Uuid::new_v4().simple().to_string();
        admin
            .batch_execute(&format!(
                "CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
            ))
            .await
            .expect("create isolated NOSUPERUSER Coordinator role");
        admin_task.abort();

        let owned = OwnedCoordinator {
            database: database.clone(),
            namespace: namespace.clone(),
            role: role.clone(),
        };

        let mut runtime_url = Url::parse(&database).expect("parse COORDINATOR_TEST_DATABASE_URL");
        runtime_url
            .set_username(&role)
            .expect("set isolated Coordinator runtime role");
        runtime_url
            .set_password(Some(&password))
            .expect("set isolated Coordinator runtime password");

        for (name, bytes) in [
            ("runtime-database", runtime_url.as_str().as_bytes()),
            ("migration-database", database.as_bytes()),
            ("state-key", &[0x51u8; 32] as &[u8]),
            ("admission-key", &[0x52u8; 32] as &[u8]),
            ("audit-key", &[0x54u8; 32] as &[u8]),
            ("event-key", &EVENT_SIGNING_KEY as &[u8]),
            ("client-key", fixtures::ED25519_PRIVATE_JWK.as_bytes()),
        ] {
            private_file(&root.path().join(name), bytes);
        }

        let reserved_port = ReservedPort::new();
        let address = reserved_port.address();
        let origin = format!("http://{address}");
        let runtime = json!({
            "apiVersion": "id.registrystack.org/formats/coordinator/runtime/v1",
            "kind": "CoordinatorRuntimeConfig",
            "secretProviders": {"file": {"root": root.path()}},
            "database": {
                "runtimeUrlRef": "secret:file/runtime-database",
                "migrationUrlRef": "secret:file/migration-database",
                "transport": "loopback-plaintext"
            },
            "namespace": namespace,
            "connections": spec.connections,
            "eventSources": {
                (spec.event_source_key.as_str()): {
                    "source": spec.event_source,
                    "triggers": {
                        (spec.workflow_id.as_str()): {
                            (spec.trigger_id.as_str()): {
                                "hmacSha256KeyRef": "secret:file/event-key"
                            }
                        }
                    }
                }
            },
            "deployment": {
                "databaseId": format!("office-answer-{suffix}"),
                "runtimeRole": role,
                "operatorProfiles": [],
                "recoveryProfiles": [],
                "workflows": {
                    (spec.workflow_id.as_str()): {
                        "package": {
                            "root": package_dir,
                            "expectedDigest": package_digest
                        },
                        "startingProfiles": [],
                        "operatorProfiles": ["operator", "recovery"],
                        "recoveryProfiles": ["recovery"]
                    }
                },
                "listener": {
                    "bind": address.to_string(),
                    "tlsTermination": "development-loopback"
                },
                "authentication": {
                    "issuers": {
                        "main": {
                            "issuer": issuer.issuer(),
                            "audience": COORDINATOR_AUDIENCE,
                            "scopeClaim": "scope",
                            "jwksSource": {
                                "type": "uri",
                                "uri": issuer.jwks_uri()
                            },
                            "allowedClients": "from-access-profiles"
                        }
                    },
                    "accessProfiles": {
                        "operator": {
                            "actsAs": "operator",
                            "requesterClients": [COORDINATOR_OPERATOR_CLIENT],
                            "subjects": [COORDINATOR_OPERATOR_SUBJECT],
                            "requiredScopes": ["coordinator:operate"]
                        },
                        "recovery": {
                            "actsAs": "operator",
                            "requesterClients": [COORDINATOR_RECOVERY_CLIENT],
                            "subjects": [COORDINATOR_RECOVERY_SUBJECT],
                            "requiredScopes": ["coordinator:operate", "coordinator:recover"]
                        }
                    }
                },
                "auditFile": root.path().join("audit.jsonl"),
                "auditKeyRef": "secret:file/audit-key",
                "activeStateKey": 1,
                "stateKeys": {
                    "1": {"keyRef": "secret:file/state-key"}
                },
                "admissionKeyRef": "secret:file/admission-key"
            }
        });

        let runtime_config_path = root.path().join("runtime.yaml");
        private_file(
            &runtime_config_path,
            serde_norway::to_string(&runtime)
                .expect("serialize Coordinator runtime.yaml")
                .as_bytes(),
        );

        run_coordinatorctl(
            &[
                OsStr::new("--runtime-config"),
                runtime_config_path.as_os_str(),
                OsStr::new("apply"),
            ],
            &root.path().join("apply.log"),
        );

        let service_log_path = root.path().join("service.log");
        private_file(&service_log_path, b"");

        let client = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .build()
            .expect("build loopback Coordinator reqwest client");

        let process =
            spawn_and_wait_ready(&client, &origin, &runtime_config_path, &service_log_path).await;

        let operator_token = issuer.issue_access_token(
            COORDINATOR_OPERATOR_CLIENT,
            COORDINATOR_OPERATOR_SUBJECT,
            COORDINATOR_AUDIENCE,
            "coordinator:operate",
            "human",
        );
        let recovery_token = issuer.issue_access_token(
            COORDINATOR_RECOVERY_CLIENT,
            COORDINATOR_RECOVERY_SUBJECT,
            COORDINATOR_AUDIENCE,
            "coordinator:operate coordinator:recover",
            "human",
        );

        Self {
            origin,
            workflow_id: spec.workflow_id,
            package_digest,
            trigger_id: spec.trigger_id,
            event_type: spec.event_type,
            data_schema: spec.data_schema,
            runtime_config_path,
            service_log_path,
            operator_token,
            recovery_token,
            client,
            process: Some(process),
            _port: reserved_port,
            owned,
            root,
        }
    }

    pub fn stop_process(&mut self) {
        let process = self
            .process
            .take()
            .expect("NativeCoordinator process must be running before stop_process");
        let status = process.kill_and_wait();
        assert!(
            !status.success(),
            "killed Coordinator process must report non-zero exit status, got {status}"
        );
    }

    pub async fn restart_process(&mut self) {
        assert!(
            self.process.is_none(),
            "NativeCoordinator process must be stopped before restart_process"
        );
        let process = spawn_and_wait_ready(
            &self.client,
            &self.origin,
            &self.runtime_config_path,
            &self.service_log_path,
        )
        .await;
        self.process = Some(process);
    }

    /// Where a producer delivers events that start this workflow.
    pub fn event_url(&self) -> String {
        format!(
            "{}/v1/events/{}/{}",
            self.origin, self.workflow_id, self.trigger_id
        )
    }

    pub async fn admit_signed_event(
        &self,
        event_id: &str,
        application: &str,
        revision: u64,
    ) -> Uuid {
        self.admit_signed_event_with_data(event_id, application, revision, json!({}))
            .await
    }

    pub async fn admit_signed_event_with_data(
        &self,
        event_id: &str,
        application: &str,
        revision: u64,
        data: Value,
    ) -> Uuid {
        let uuid_id = event_uuid(event_id).to_string();
        let revision = i64::try_from(revision).expect("event recordRevision fits in i64");
        assert!(revision >= 1, "HookEnvelope requires recordRevision >= 1");

        // Normalized UTC whole-second RFC 3339 spelling matches HookEnvelope's
        // canonical wire form without sub-millisecond digits.
        let now_rfc3339 = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let envelope = json!({
            "id": uuid_id,
            "type": self.event_type,
            "source": EVENT_SOURCE_ID,
            "time": now_rfc3339,
            "subject": {
                "recordReference": application,
                "recordRevision": revision,
            },
            "dataschema": self.data_schema,
            "data": data,
            "causation": {
                "root": uuid_id,
                "hop": 0,
            }
        });
        let body = canonicalize_json(&envelope).expect("canonicalize hook event envelope");
        HookEnvelope::from_canonical_bytes(&body, &EnvelopeLimits::default())
            .expect("synthetic event body satisfies canonical HookEnvelope contract");

        let keys = DeliveryKeys::new(
            DeliveryKey::new(&EVENT_SIGNING_KEY).expect("valid EVENT_SIGNING_KEY"),
            None,
        )
        .expect("build EVENT_SIGNING_KEY DeliveryKeys");
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after UNIX_EPOCH")
            .as_secs();
        let signature =
            sign(&keys, &uuid_id, timestamp, &body).expect("sign Standard Webhooks event delivery");

        let url = self.event_url();
        let response = self
            .client
            .post(&url)
            .header("content-type", "application/json")
            .header("webhook-id", &uuid_id)
            .header("webhook-timestamp", timestamp.to_string())
            .header("webhook-signature", signature)
            .body(body)
            .send()
            .await
            .unwrap_or_else(|error| panic!("POST {url} failed: {error}"));
        let status = response.status();
        let run_header = response
            .headers()
            .get("x-coordinator-run-id")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        if status != reqwest::StatusCode::NO_CONTENT {
            let text = response.text().await.unwrap_or_default();
            panic!(
                "Coordinator refused signed event {event_id} ({uuid_id}) at {url} with {status}: {text}\nservice.log tail:\n{}",
                read_log_tail(&self.service_log_path)
            );
        }
        let run_id =
            run_header.expect("Coordinator 204 event admission carries x-coordinator-run-id");
        Uuid::parse_str(&run_id).expect("x-coordinator-run-id is a valid UUID")
    }

    pub async fn status(&self, run: Uuid) -> Value {
        let url = format!("{}/v1/runs/{run}", self.origin);
        let response = self
            .client
            .get(&url)
            .bearer_auth(&self.operator_token)
            .send()
            .await
            .unwrap_or_else(|error| panic!("GET {url} failed: {error}"));
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        assert!(status.is_success(), "GET {url} returned {status}: {body}");
        serde_json::from_str(&body).expect("parse Coordinator RunStatus JSON")
    }

    pub async fn inspect(&self, run: Uuid) -> Value {
        let url = format!("{}/v1/runs/{run}/inspect", self.origin);
        let response = self
            .client
            .get(&url)
            .bearer_auth(&self.operator_token)
            .send()
            .await
            .unwrap_or_else(|error| panic!("GET {url} failed: {error}"));
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        assert!(status.is_success(), "GET {url} returned {status}: {body}");
        serde_json::from_str(&body).expect("parse Coordinator RunInspection JSON")
    }

    pub async fn list_by_office(&self, office: &str) -> Value {
        let url = format!("{}/v1/runs", self.origin);
        let response = self
            .client
            .get(&url)
            .query(&[("office", office)])
            .bearer_auth(&self.operator_token)
            .send()
            .await
            .unwrap_or_else(|error| panic!("GET {url}?office={office} failed: {error}"));
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        assert!(
            status.is_success(),
            "GET {url}?office={office} returned {status}: {body}"
        );
        serde_json::from_str(&body).expect("parse Coordinator RunList JSON")
    }

    /// Verify the active runtime configuration still pins the exact package
    /// directory and digest without re-packaging.
    #[allow(dead_code)]
    pub fn verify_pinned_package(&self, expected_dir: &Path, expected_digest: &str) {
        assert_eq!(
            self.package_digest.as_str(),
            expected_digest,
            "Coordinator package digest drifted from authored bundle"
        );
        let raw = std::fs::read(&self.runtime_config_path)
            .expect("read Coordinator runtime.yaml to verify pinned package");
        let runtime = registry_platform_yaml::Reader::new("runtime.yaml")
            .scan(&raw)
            .expect("scan Coordinator runtime.yaml")
            .expect("Coordinator runtime.yaml is non-empty")
            .to_json_value();
        let pkg = &runtime["deployment"]["workflows"][self.workflow_id.as_str()]["package"];
        assert!(
            pkg["root"].as_str()
                == Some(expected_dir.to_str().expect("UTF-8 package directory path")),
            "runtime.yaml package.root must match the authored package directory"
        );
        assert_eq!(
            pkg["expectedDigest"].as_str(),
            Some(expected_digest),
            "runtime.yaml expectedDigest must match the authored package digest"
        );
    }

    /// Ask Coordinator through its public operator HTTP contract
    /// (`POST /v1/runs/{run}/check`) to bring forward the next authoritative
    /// read of a waiting step without any direct database edits.
    #[allow(dead_code)]
    pub async fn check_now(&self, run: Uuid, step: &str) {
        let url = format!("{}/v1/runs/{run}/check", self.origin);
        let response = self
            .client
            .post(&url)
            .bearer_auth(&self.operator_token)
            .json(&json!({ "step": step }))
            .send()
            .await
            .expect("POST /v1/runs/<run>/check failed");
        let status = response.status();
        assert!(
            status.is_success(),
            "POST /v1/runs/<run>/check for step {step} returned HTTP {status}"
        );
    }

    pub async fn retry_same(&self, run: Uuid, reason_code: &str, operator_reference: &str) {
        let url = format!("{}/v1/runs/{run}/retry-same", self.origin);
        let response = self
            .client
            .post(&url)
            .bearer_auth(&self.recovery_token)
            .json(&json!({
                "reasonCode": reason_code,
                "operatorReference": operator_reference,
            }))
            .send()
            .await
            .unwrap_or_else(|error| panic!("POST {url} failed: {error}"));
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        assert!(status.is_success(), "POST {url} returned {status}: {body}");
    }

    /// Wait until the run is `running` with an active wait on `step` whose
    /// observation count has reached `min_observations` and a future
    /// `nextDueAt` is scheduled, so killing or advancing the wait cannot race
    /// against an in-flight lease or target a different wait step.
    pub async fn wait_for_wait_observations(
        &self,
        run: Uuid,
        step: &str,
        min_observations: u64,
        timeout: Duration,
    ) -> (Value, Value) {
        let deadline = Instant::now() + timeout;
        loop {
            let inspect = self.inspect(run).await;
            let current = inspect["run"].clone();
            let settled_wait = inspect["waits"].as_array().is_some_and(|waits| {
                waits.iter().any(|wait| {
                    wait["step"].as_str() == Some(step)
                        && wait["observations"]
                            .as_u64()
                            .is_some_and(|n| n >= min_observations)
                        && wait["nextObservationAt"].is_string()
                })
            });
            if current["state"] == "running" && settled_wait && current["nextDueAt"].is_string() {
                return (current, inspect);
            }
            let state = current["state"].as_str().unwrap_or_default();
            assert!(
                !is_terminal_state(state),
                "run {run} terminated ({state}) before reaching step={step} observations>={min_observations}: {current}\nservice.log tail:\n{}",
                read_log_tail(&self.service_log_path)
            );
            assert!(
                Instant::now() < deadline,
                "timed out after {timeout:?} waiting for run {run} step={step} observations>={min_observations}; status={current} inspect={inspect}\nservice.log tail:\n{}",
                read_log_tail(&self.service_log_path)
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn wait_for_active_wait(
        &self,
        run: Uuid,
        step: &str,
        timeout: Duration,
    ) -> (Value, Value) {
        self.wait_for_wait_observations(run, step, 1, timeout).await
    }

    /// Wait for the worker to schedule the repeat. A call in flight is also
    /// uncertain, but has no next due time until the worker records the loss.
    pub async fn wait_for_lost_response(&self, run: Uuid, timeout: Duration) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let current = self.status(run).await;
            assert_eq!(current["state"], "running", "{current}");
            if current["uncertain"] == true && current["nextDueAt"].is_string() {
                assert_eq!(current["failureCode"], "transport-uncertain", "{current}");
                return current;
            }
            assert!(
                Instant::now() < deadline,
                "run {run} did not schedule a repeat after losing the reply: {current}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn wait_for_state(
        &self,
        run: Uuid,
        expected_state: &str,
        timeout: Duration,
    ) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let current = self.status(run).await;
            let state = current["state"].as_str().unwrap_or_default();
            if state == expected_state {
                return current;
            }
            if is_terminal_state(state) && state != expected_state {
                panic!(
                    "run {run} entered unexpected terminal state {state} while waiting for state={expected_state}: {current}\nservice.log tail:\n{}",
                    read_log_tail(&self.service_log_path)
                );
            }
            if Instant::now() >= deadline {
                panic!(
                    "timed out after {timeout:?} waiting for run {run} state={expected_state}; last status={current}\nservice.log tail:\n{}",
                    read_log_tail(&self.service_log_path)
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Timing acceleration: shift only `completion_waits` (`started_at`,
    /// `timeout_at`, `not_before`) backward using a single
    /// `statement_timestamp()` anchor so `(timeout_at - started_at)` is
    /// preserved with zero microsecond drift (no lost or phantom observation
    /// budget), plus wake pending `jobs.next_attempt_at` for one `(run, step)`
    /// in the isolated schema, leaving `runs.deadline_at` untouched.
    pub async fn expire_wait_timeout_only(&self, run: Uuid, step: &str) {
        let ns = &self.owned.namespace;
        let (admin, connection) = tokio_postgres::connect(&self.owned.database, NoTls)
            .await
            .expect("connect to Coordinator admin database");
        let task = tokio::spawn(connection);
        let rows = admin
            .query(
                &format!(
                    "WITH before_wait AS ( \
                         SELECT (timeout_at - started_at) AS original_duration \
                           FROM {ns}.completion_waits \
                          WHERE run_id = $1 AND step = $2 \
                     ) \
                     UPDATE {ns}.completion_waits AS w \
                        SET started_at = (statement_timestamp() - interval '1 second') - b.original_duration, \
                            timeout_at = statement_timestamp() - interval '1 second', \
                            not_before = statement_timestamp() - interval '1 second' \
                       FROM before_wait AS b \
                      WHERE w.run_id = $1 AND w.step = $2 \
                     RETURNING ((w.timeout_at - w.started_at) = b.original_duration)"
                ),
                &[&run, &step],
            )
            .await
            .expect("expire isolated wait timeout_at");
        assert_eq!(
            rows.len(),
            1,
            "expected exactly 1 completion_waits row for run {run} step {step}"
        );
        assert!(
            rows[0].get::<_, bool>(0),
            "accelerated expiry for run {run} step {step} must preserve exact (timeout_at - started_at) budget without microsecond drift"
        );
        let updated_jobs = admin
            .execute(
                &format!(
                    "UPDATE {ns}.jobs \
                        SET next_attempt_at = clock_timestamp() \
                      WHERE run_id = $1 AND step = $2 AND state = 'pending'"
                ),
                &[&run, &step],
            )
            .await
            .expect("wake pending job for expired wait");
        assert_eq!(
            updated_jobs, 1,
            "expected exactly 1 pending job row for expired wait run {run} step {step}"
        );
        task.abort();
    }

    /// Timing acceleration: bring forward only `completion_waits.not_before`
    /// and pending `jobs.next_attempt_at` for one `(run, step)` without
    /// altering any deadline or timeout.
    pub async fn advance_wait_not_before(&self, run: Uuid, step: &str) {
        let ns = &self.owned.namespace;
        let (admin, connection) = tokio_postgres::connect(&self.owned.database, NoTls)
            .await
            .expect("connect to Coordinator admin database");
        let task = tokio::spawn(connection);
        let updated_waits = admin
            .execute(
                &format!(
                    "UPDATE {ns}.completion_waits \
                        SET not_before = clock_timestamp() - interval '1 second' \
                      WHERE run_id = $1 AND step = $2"
                ),
                &[&run, &step],
            )
            .await
            .expect("advance isolated wait not_before");
        assert_eq!(
            updated_waits, 1,
            "expected exactly 1 completion_waits row for run {run} step {step}"
        );
        let updated_jobs = admin
            .execute(
                &format!(
                    "UPDATE {ns}.jobs \
                        SET next_attempt_at = clock_timestamp() \
                      WHERE run_id = $1 AND step = $2 AND state = 'pending'"
                ),
                &[&run, &step],
            )
            .await
            .expect("wake pending job for advanced wait");
        assert_eq!(
            updated_jobs, 1,
            "expected exactly 1 pending job row for advanced wait run {run} step {step}"
        );
        task.abort();
    }

    /// Let days pass for one waiting run: every saved time moves back together,
    /// so that the case, its wait and its notice keep their distances.
    #[allow(dead_code)]
    pub async fn pass_days(&self, run: Uuid, step: &str, days: i32) {
        let ns = &self.owned.namespace;
        let (mut admin, connection) = tokio_postgres::connect(&self.owned.database, NoTls)
            .await
            .expect("connect to Coordinator admin database");
        let task = tokio::spawn(connection);
        let transaction = admin.transaction().await.expect("begin the passing days");
        let runs = transaction
            .execute(
                &format!(
                    "UPDATE {ns}.runs \
                        SET admitted_at = admitted_at - ($2::integer * interval '1 day'), \
                            deadline_at = deadline_at - ($2::integer * interval '1 day') \
                      WHERE run_id = $1"
                ),
                &[&run, &days],
            )
            .await
            .expect("move the times of the run");
        let waits = transaction
            .execute(
                &format!(
                    "UPDATE {ns}.completion_waits \
                        SET started_at = started_at - ($3::integer * interval '1 day'), \
                            timeout_at = timeout_at - ($3::integer * interval '1 day'), \
                            not_before = statement_timestamp() - interval '1 second' \
                      WHERE run_id = $1 AND step = $2"
                ),
                &[&run, &step, &days],
            )
            .await
            .expect("move the times of the wait");
        let jobs = transaction
            .execute(
                &format!(
                    "UPDATE {ns}.jobs \
                        SET next_attempt_at = statement_timestamp() \
                      WHERE run_id = $1 AND step = $2 AND state = 'pending'"
                ),
                &[&run, &step],
            )
            .await
            .expect("wake the waiting job");
        assert_eq!((runs, waits, jobs), (1, 1, 1), "run {run} step {step}");
        transaction.commit().await.expect("commit the passing days");
        task.abort();
    }

    /// Everything that the service wrote outside its database.
    #[allow(dead_code)]
    pub fn written(&self) -> String {
        ["service.log", "audit.jsonl"]
            .map(|name| {
                let path = self.root.path().join(name);
                std::fs::read_to_string(&path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
            })
            .concat()
    }

    /// Timing acceleration: shift ONLY `completion_waits.started_at` back past
    /// `after_seconds` and wake the single pending wait job so a conditional
    /// reminder becomes due on the next live Casework poll, without altering
    /// `completion_waits.timeout_at` or `runs.deadline_at`.
    #[allow(dead_code)]
    pub async fn make_reminder_due_only(&self, run: Uuid, step: &str, after_seconds: u32) {
        let ns = &self.owned.namespace;
        let (admin, connection) = tokio_postgres::connect(&self.owned.database, NoTls)
            .await
            .expect("connect to Coordinator admin database");
        let task = tokio::spawn(connection);
        let shift_seconds = i32::try_from(after_seconds)
            .expect("reminder after_seconds fits in i32")
            .checked_add(1)
            .expect("reminder shift_seconds overflow");
        let rows = admin
            .query(
                &format!(
                    "UPDATE {ns}.completion_waits \
                        SET started_at = statement_timestamp() - ($3::integer * interval '1 second'), \
                            not_before = statement_timestamp() - interval '1 second' \
                      WHERE run_id = $1 AND step = $2 \
                  RETURNING (timeout_at > statement_timestamp())"
                ),
                &[&run, &step, &shift_seconds],
            )
            .await
            .expect("accelerate reminder due threshold");
        assert_eq!(
            rows.len(),
            1,
            "expected exactly 1 completion_waits row for reminder acceleration run {run} step {step}"
        );
        assert!(
            rows[0].get::<_, bool>(0),
            "reminder acceleration must leave timeout_at in the future"
        );
        let updated_jobs = admin
            .execute(
                &format!(
                    "UPDATE {ns}.jobs \
                        SET next_attempt_at = statement_timestamp() \
                      WHERE run_id = $1 AND step = $2 AND state = 'pending'"
                ),
                &[&run, &step],
            )
            .await
            .expect("wake pending job for due reminder");
        assert_eq!(
            updated_jobs, 1,
            "expected exactly 1 pending job row for due reminder run {run} step {step}"
        );
        task.abort();
    }
}

fn is_terminal_state(state: &str) -> bool {
    matches!(
        state,
        "finished" | "failed" | "cancelled" | "cancelled-after-effect" | "expired"
    )
}

fn event_uuid(event_id: &str) -> Uuid {
    if let Ok(parsed) = Uuid::parse_str(event_id) {
        return parsed;
    }
    let digest = Sha256::digest(format!("office-answer-event:{event_id}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 4 and variant bits for deterministic test event UUIDs.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

fn run_coordinatorctl(args: &[&OsStr], log_path: &Path) -> Value {
    let output = super::coordinatorctl_command()
        .args(["--format", "json"])
        .args(args)
        .output()
        .expect("run coordinatorctl");
    let mut combined = output.stdout.clone();
    combined.extend_from_slice(&output.stderr);
    private_file(log_path, &combined);
    if !output.status.success() {
        panic!(
            "coordinatorctl {:?} failed with {}; inspect {}\nstdout: {}\nstderr: {}",
            args,
            output.status,
            log_path.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    serde_json::from_slice(&output.stdout).expect("coordinatorctl --format json must return JSON")
}

async fn spawn_and_wait_ready(
    client: &reqwest::Client,
    origin: &str,
    runtime_config_path: &Path,
    service_log_path: &Path,
) -> CoordinatorProcess {
    let mut process = CoordinatorProcess::spawn(runtime_config_path, service_log_path);
    let ready_url = format!("{origin}/ready");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(exit) = process.try_wait() {
            panic!(
                "native Coordinator exited early with {exit}; inspect {}\nservice.log tail:\n{}",
                service_log_path.display(),
                read_log_tail(service_log_path),
            );
        }
        if client
            .get(&ready_url)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
        {
            return process;
        }
        assert!(
            Instant::now() < deadline,
            "native Coordinator was not ready within 30s; inspect {}\nservice.log tail:\n{}",
            service_log_path.display(),
            read_log_tail(service_log_path),
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn read_log_tail(path: &Path) -> String {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return "<unreadable log>".to_owned();
    };
    let lines: Vec<&str> = contents.lines().collect();
    let start = lines.len().saturating_sub(40);
    lines[start..].join("\n")
}
